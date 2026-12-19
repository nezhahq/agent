package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/nezhahq/agent/model"
	pb "github.com/nezhahq/agent/proto"
)

const (
	mcpFsReadDefaultMax = 1 * 1024 * 1024
	mcpFsWriteMaxSize   = 8 * 1024 * 1024
	mcpFsListMaxEntries = 5000
)

// mcpReply 把任意 result 结构序列化为 JSON 字符串，写入 pb.TaskResult.Data，并标 Successful。
// 任何序列化失败回退到一个明显的错误字符串，保证 dashboard 始终收到合法 JSON。
func mcpReply(result *pb.TaskResult, payload any) {
	b, err := json.Marshal(payload)
	if err != nil {
		result.Successful = false
		result.Data = `{"error":"agent: failed to marshal result"}`
		return
	}
	// JSON escaping can multiply the byte count even for bounded reads and
	// exec output. Leave space for the TaskResult envelope in a 4 MiB RPC.
	if len(b) > (4<<20)-1024 {
		b = []byte(`{"error":"encoded result too large; request a smaller range or output limit"}`)
	}
	result.Successful = true
	result.Data = string(b)
}

// mcpReplyError 用于无法构造结构化结果（例如反序列化入参失败）的情况。
func mcpReplyError(result *pb.TaskResult, msg string) {
	result.Successful = false
	result.Data = msg
}

// ---------- fs helpers ----------

// resolveFsPath 校验 MCP fs.* 工具传入的目标路径。
//
// 契约（详见 mcp_fs_path_contract_test.go）：
//   - 只校验路径是 agent 宿主机上的绝对路径（filepath.IsAbs）。
//   - 不在 agent 进程内做 sandbox：调用方能动哪些路径完全取决于 agent
//     进程的文件系统权限。上层授权（PAT scope / server whitelist / MCP
//     kill switch）已经决定了某个调用方能不能命中"这台 agent"。
//   - root 形状路径（"/"、"C:\"、"\\srv\share"）由 mcp_fs_root_guard.go
//     的 isFilesystemRoot 单独拒绝，避免 os.RemoveAll("/") 这类灾难。
//
// 若未来要引入沙箱根目录，必须同步更新 mcp_fs_path_contract_test.go
// 里的契约测试。
func resolveFsPath(p string) (string, error) {
	if p == "" {
		return "", errors.New("path required")
	}
	// Bound work before cleaning and walking missing ancestors, including on
	// platforms supporting extended-length paths.
	if len(p) > 32767 || strings.Count(p, "/")+strings.Count(p, `\`) > 1024 {
		return "", errors.New("path exceeds supported length or depth")
	}
	if hasWindowsADSSuffix(p) {
		return "", errors.New("alternate data stream (ADS) paths are not supported")
	}
	clean := filepath.Clean(p)
	if !filepath.IsAbs(clean) {
		return "", errors.New("path must be absolute")
	}
	if hasWindowsADSSuffix(clean) {
		return "", errors.New("alternate data stream (ADS) paths are not supported")
	}
	return clean, nil
}

func fileTypeOf(mode os.FileMode) string {
	switch {
	case mode&os.ModeDir != 0:
		return "dir"
	case mode&os.ModeSymlink != 0:
		return "symlink"
	case mode&os.ModeDevice != 0, mode&os.ModeNamedPipe != 0, mode&os.ModeSocket != 0:
		return "special"
	default:
		return "file"
	}
}

func makeEntry(name string, info os.FileInfo, parent *os.Root) model.FsEntry {
	e := model.FsEntry{
		Name:        name,
		Type:        fileTypeOf(info.Mode()),
		Size:        info.Size(),
		Mode:        fmt.Sprintf("%#o", info.Mode().Perm()),
		ModTimeUnix: info.ModTime().Unix(),
	}
	if info.Mode()&os.ModeSymlink != 0 {
		e.IsSymlink = true
		if tgt, err := parent.Readlink(name); err == nil {
			e.LinkTarget = tgt
		}
	}
	return e
}

// ---------- fs.list ----------

func handleFsListTaskWithConfig(gates taskFeatureGates, task *pb.Task, result *pb.TaskResult) {
	handleFsListWithContext(context.Background(), gates, task, result)
}

func handleFsListWithContext(ctx context.Context, gates taskFeatureGates, task *pb.Task, result *pb.TaskResult) {
	if gates.disableCommandExecute {
		mcpReply(result, model.FsListResult{Error: "agent disabled file operations"})
		return
	}
	var req model.FsListRequest
	if err := json.Unmarshal([]byte(task.GetData()), &req); err != nil {
		mcpReplyError(result, "invalid request: "+err.Error())
		return
	}
	clean, err := resolveFsPath(req.Path)
	if err != nil {
		mcpReply(result, model.FsListResult{Error: err.Error()})
		return
	}
	// Lstat-gate before os.Open: opening a FIFO/socket read-only blocks until
	// a peer appears, and this task has no timeout — a FIFO target would pin
	// the goroutine forever (remote DoS). Only directories are listable;
	// reject everything else up front (mirrors fs.read's IsRegular guard).
	li, err := mcpPathInfo(clean)
	if err != nil {
		mcpReply(result, model.FsListResult{Error: fsErrMsg(err)})
		return
	}
	if !li.IsDir() {
		mcpReply(result, model.FsListResult{Error: "path is not a directory"})
		return
	}
	// Bound both the scan and encoded output. Total is a lower bound on a
	// truncated scan, even when every entry is hidden.
	//
	// openDirNoFollow（非阻塞 + O_DIRECTORY + O_NOFOLLOW）取代 os.Open：消除
	// Lstat 确认目录后、打开前目标被换成 FIFO/symlink 的 TOCTOU——否则只读
	// 打开 FIFO 会永久阻塞这个无超时的 goroutine（远程 DoS）。
	dirf, err := openDirNoFollow(clean)
	if err != nil {
		mcpReply(result, model.FsListResult{Error: fsErrMsg(err)})
		return
	}
	defer dirf.Close()
	root, err := mcpListingRoot(dirf)
	if err != nil {
		mcpReply(result, model.FsListResult{Error: fsErrMsg(err)})
		return
	}
	defer root.Close()
	const fsListReadDirBatch = 256
	total, scanned := 0, 0
	remainingBytes := 3 << 20 // leave room for JSON metadata and RPC framing
	truncated := false
	out := make([]model.FsEntry, 0, mcpFsListMaxEntries)
	for {
		if ctx.Err() != nil {
			mcpReply(result, model.FsListResult{Error: "task cancelled"})
			return
		}
		batch, readErr := dirf.Readdirnames(fsListReadDirBatch)
		scanned += len(batch)
		for _, name := range batch {
			if !req.ShowHidden && strings.HasPrefix(name, ".") {
				continue
			}
			total++
			if truncated || len(out) >= mcpFsListMaxEntries {
				truncated = true
				continue
			}
			info, err := root.Lstat(name)
			if err != nil {
				continue
			}
			entry := makeEntry(name, info, root)
			encoded, err := json.Marshal(entry)
			if err != nil || len(encoded)+1 > remainingBytes {
				truncated = true
				continue
			}
			remainingBytes -= len(encoded) + 1
			out = append(out, entry)
		}
		if scanned >= 65536 && readErr == nil {
			truncated = true
			break
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			mcpReply(result, model.FsListResult{Error: fsErrMsg(readErr)})
			return
		}
	}
	mcpReply(result, model.FsListResult{Entries: out, Truncated: truncated, Total: total})
}

// ---------- fs.read ----------

func handleFsReadTaskWithConfig(gates taskFeatureGates, task *pb.Task, result *pb.TaskResult) {
	if gates.disableCommandExecute {
		mcpReply(result, model.FsReadResult{Error: "agent disabled file operations"})
		return
	}
	var req model.FsReadRequest
	if err := json.Unmarshal([]byte(task.GetData()), &req); err != nil {
		mcpReplyError(result, "invalid request: "+err.Error())
		return
	}
	clean, err := resolveFsPath(req.Path)
	if err != nil {
		_, msg := sanitizeFsError(err)
		mcpReply(result, model.FsReadResult{Error: msg})
		return
	}
	li, err := mcpPathInfo(clean)
	if err != nil {
		_, msg := sanitizeFsError(err)
		mcpReply(result, model.FsReadResult{Error: msg})
		return
	}
	if !li.Mode().IsRegular() {
		mcpReply(result, model.FsReadResult{Error: "path is not a regular file"})
		return
	}
	f, err := openRegularNoFollow(clean)
	if err != nil {
		_, msg := sanitizeFsError(err)
		mcpReply(result, model.FsReadResult{Error: msg})
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		_, msg := sanitizeFsError(err)
		mcpReply(result, model.FsReadResult{Error: msg})
		return
	}
	if !fi.Mode().IsRegular() {
		mcpReply(result, model.FsReadResult{Error: "path is not a regular file"})
		return
	}
	totalSize := fi.Size()

	if req.Offset > 0 {
		if _, err := f.Seek(req.Offset, io.SeekStart); err != nil {
			_, msg := sanitizeFsError(err)
			mcpReply(result, model.FsReadResult{Error: msg})
			return
		}
	}

	maxRead := req.Length
	if maxRead <= 0 || maxRead > mcpFsReadDefaultMax {
		maxRead = mcpFsReadDefaultMax
	}
	buf := make([]byte, maxRead)
	n, rerr := io.ReadFull(f, buf)
	if rerr != nil && !errors.Is(rerr, io.ErrUnexpectedEOF) && !errors.Is(rerr, io.EOF) {
		_, msg := sanitizeFsError(rerr)
		mcpReply(result, model.FsReadResult{Error: msg})
		return
	}
	data := buf[:n]
	truncated := req.Offset+int64(n) < totalSize

	encoding := req.Encoding
	if encoding == "" {
		encoding = "utf8"
	}
	var encoded string
	switch encoding {
	case "utf8":
		// JSON silently substitutes invalid sequences, so a later save would
		// not preserve the bytes covered by the returned digest.
		if !utf8.Valid(data) {
			mcpReply(result, model.FsReadResult{Error: "invalid UTF-8 range; use base64 for binary or partial reads"})
			return
		}
		encoded = string(data)
	case "base64":
		encoded = base64.StdEncoding.EncodeToString(data)
	default:
		mcpReply(result, model.FsReadResult{Error: "unknown encoding: " + encoding})
		return
	}
	sum := sha256.Sum256(data)
	mcpReply(result, model.FsReadResult{
		Content:   encoded,
		Encoding:  encoding,
		Size:      int64(n),
		SHA256:    hex.EncodeToString(sum[:]),
		Truncated: truncated,
	})
}

// ---------- fs.write ----------

func handleFsWriteTaskWithConfig(gates taskFeatureGates, task *pb.Task, result *pb.TaskResult) {
	handleFsWriteWithContext(context.Background(), gates, task, result)
}
func handleFsWriteWithContext(ctx context.Context, gates taskFeatureGates, task *pb.Task, result *pb.TaskResult) {
	if gates.disableCommandExecute {
		mcpReply(result, model.FsWriteResult{Error: "agent disabled file operations"})
		return
	}
	var req model.FsWriteRequest
	if err := json.Unmarshal([]byte(task.GetData()), &req); err != nil {
		mcpReplyError(result, "invalid request: "+err.Error())
		return
	}
	clean, err := resolveFsPath(req.Path)
	if err != nil {
		mcpReply(result, model.FsWriteResult{Error: fsErrMsg(err)})
		return
	}
	if err := refuseFsTransferUploadAtRoot(clean); err != nil {
		mcpReply(result, model.FsWriteResult{Error: fsErrMsg(err)})
		return
	}

	encoding := req.Encoding
	if encoding == "" {
		encoding = "utf8"
	}
	var data []byte
	switch encoding {
	case "utf8":
		data = fsWriteUTF8Data(req.Content)
	case "base64":
		b, decErr := base64.StdEncoding.DecodeString(req.Content)
		if decErr != nil {
			mcpReply(result, model.FsWriteResult{Error: "invalid base64: " + decErr.Error()})
			return
		}
		data = b
	default:
		mcpReply(result, model.FsWriteResult{Error: "unknown encoding: " + encoding})
		return
	}
	if len(data) > mcpFsWriteMaxSize {
		mcpReply(result, model.FsWriteResult{Error: "content exceeds max write size"})
		return
	}

	err = writeMCPFile(ctx, clean, req.Mode, req.IfMatchSHA256, req.CreateDirs, func(writer io.Writer) error {
		_, err := writer.Write(data)
		return err
	})
	if err != nil {
		mcpReply(result, model.FsWriteResult{Error: writeTargetError(err)})
		return
	}
	sum := sha256.Sum256(data)
	mcpReply(result, model.FsWriteResult{
		Size:   int64(len(data)),
		SHA256: hex.EncodeToString(sum[:]),
	})
}

// ---------- fs.delete ----------

func handleFsDeleteTaskWithConfig(gates taskFeatureGates, task *pb.Task, result *pb.TaskResult) {
	handleFsDeleteWithContext(context.Background(), gates, task, result)
}
func handleFsDeleteWithContext(ctx context.Context, gates taskFeatureGates, task *pb.Task, result *pb.TaskResult) {
	if gates.disableCommandExecute {
		mcpReply(result, model.FsDeleteResult{Error: "agent disabled file operations"})
		return
	}
	var req model.FsDeleteRequest
	if err := json.Unmarshal([]byte(task.GetData()), &req); err != nil {
		mcpReplyError(result, "invalid request: "+err.Error())
		return
	}
	clean, err := resolveFsPath(req.Path)
	if err != nil {
		mcpReply(result, model.FsDeleteResult{Error: fsErrMsg(err)})
		return
	}
	if isFilesystemRoot(clean) {
		mcpReply(result, model.FsDeleteResult{Error: "refusing to delete root"})
		return
	}
	count, err := deleteMCPFile(ctx, clean, req.Recursive)
	if err != nil {
		message := fsErrMsg(err)
		if errors.Is(err, syscall.EISDIR) {
			message = "is a directory; pass recursive=true to remove"
		}
		mcpReply(result, model.FsDeleteResult{Error: message})
		return
	}
	mcpReply(result, model.FsDeleteResult{DeletedCount: count})
}
