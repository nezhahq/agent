package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/blang/semver/v4"
	"github.com/inconshreveable/go-update"
	"github.com/nezhahq/go-github-selfupdate/selfupdate"

	"github.com/nezhahq/agent/model"
	"github.com/nezhahq/agent/pkg/monitor"
	pb "github.com/nezhahq/agent/proto"
)

const (
	dashboardUpdateTimeout    = 10 * time.Minute
	dashboardUpdateCloseGrace = 10 * time.Second

	maxUpdateArchiveSize = 64 << 20
	maxUpdateBinarySize  = 256 << 20
	maxUpdateErrorLength = 512
)

// handleDashboardUpgradeTask installs the release that the dashboard streams to
// this agent, for hosts that cannot reach a release server. It reports whether
// a new binary is in place, in which case the process has to restart.
func handleDashboardUpgradeTask(parent context.Context, config *model.AgentConfig, task *pb.Task) (updated bool) {
	var target model.AgentUpdateTask
	if err := json.Unmarshal([]byte(task.GetData()), &target); err != nil || target.StreamID == "" {
		printf("面板推送更新的任务参数无效")
		return false
	}

	ctx, cancel := context.WithTimeout(parent, dashboardUpdateTimeout)
	defer cancel()
	stream, err := streamClient(ctx).IOStream(ctx)
	if err != nil {
		printf("面板推送更新 IOStream 拨号失败: %v", err)
		return false
	}
	owner := newIOStreamWriteOwner(stream, func(error) { cancel() })
	err = owner.Send(&pb.IOStreamData{Data: append([]byte{0xff, 0x05, 0xff, 0x05}, target.StreamID...)})
	if err == nil {
		err = owner.StartKeepalive(30 * time.Second)
	}
	if err != nil {
		owner.Shutdown(ctx, err)
		printf("面板推送更新连接失败: %v", err)
		return false
	}

	updated, err = receiveDashboardUpdate(streamWithSerialSender{stream: stream, sender: owner}, config, executablePath)
	if err != nil {
		printf("面板推送更新失败: %v", err)
	}
	if updated {
		// The old binary keeps running until the restart, which must not wait
		// for a dashboard that never closes the stream.
		defer time.AfterFunc(dashboardUpdateCloseGrace, cancel).Stop()
	}
	// Draining lets the dashboard finish sending what this agent turned down
	// and read the result before the stream is torn down.
	if closed := owner.CloseSendAfterQuiescence(ctx); !closed.Forced && closed.Err == nil {
		drainToEOF(stream)
	}
	return updated
}

// receiveDashboardUpdate is the agent side of the exchange described at
// model.AgentUpdateTask.
func receiveDashboardUpdate(stream fsTransferStream, config *model.AgentConfig, executable string) (updated bool, err error) {
	current, unlock, err := beginDashboardUpdate(config, executable)
	if err != nil {
		_ = sendUpdateMessage(stream, model.AgentUpdateRequest{Error: updateErrorText(err)})
		return false, err
	}
	defer func() {
		unlock()
		// The running process still reports its old version until it exits.
		if !updated {
			updateInProgress.Store(false)
		}
	}()

	source := selectUpdateSource(updateRepo, updateConfigTupleFrom(config), monitor.CachedCountryCode())
	host := "github"
	if source.kind == updateSourceAtomGit {
		host = "atomgit"
	}

	if err := sendUpdateMessage(stream, model.AgentUpdateRequest{
		Version: current.String(),
		OS:      runtime.GOOS,
		Arch:    runtime.GOARCH,
		Source:  host,
		Repo:    source.repo,
	}); err != nil {
		return false, err
	}
	frame, err := recvUpdateFrame(stream)
	if err != nil {
		return false, fmt.Errorf("receive update manifest: %w", err)
	}
	var manifest model.AgentUpdateManifest
	if err := json.Unmarshal(frame, &manifest); err != nil {
		return false, fmt.Errorf("receive update manifest: %w", err)
	}
	if manifest.Error != "" {
		return false, errors.New(manifest.Error)
	}
	if manifest.Size == 0 {
		printf("当前版本 %v 已是最新, 无需更新", current)
		return false, nil
	}

	var result model.AgentUpdateResult
	if err = installDashboardUpdate(stream, manifest, current, executable); err != nil {
		result.Error = updateErrorText(err)
	} else {
		updated = true
		result.Installed = true
		result.Version = manifest.Version
		printf("已经更新至: %v", manifest.Version)
	}
	if sendErr := sendUpdateMessage(stream, result); sendErr != nil {
		// What is on disk decides whether to restart, not who heard about it.
		printf("面板推送更新结果发送失败: %v", sendErr)
	}
	return updated, err
}

// beginDashboardUpdate enforces local policy before requesting any package.
// The caller releases the file lock but keeps the process guard until restart
// if the executable has changed.
func beginDashboardUpdate(config *model.AgentConfig, executable string) (current semver.Version, releaseFile func(), err error) {
	if config.DisableForceUpdate {
		return current, nil, errors.New("disable_force_update is set on the agent")
	}
	// Unlike a self-update, whose binary comes from a release server this agent
	// chose, this one is whatever the dashboard sends. Running it is no
	// different from running a command.
	if config.DisableCommandExecute {
		return current, nil, errors.New("disable_command_execute is set on the agent")
	}
	if config.DisableAutoUpdate {
		return current, nil, errors.New("disable_auto_update is set on the agent")
	}
	current, err = semver.Parse(version)
	if err != nil {
		return current, nil, fmt.Errorf("unknown agent version %q: %w", version, err)
	}
	if !updateInProgress.CompareAndSwap(false, true) {
		return current, nil, errors.New("another update is in progress")
	}
	unlock, err := acquireSelfUpdateLock(executable)
	if err != nil {
		updateInProgress.Store(false)
		return current, nil, fmt.Errorf("acquire self-update lock: %w", err)
	}
	return current, unlock, nil
}

func installDashboardUpdate(stream fsTransferStream, manifest model.AgentUpdateManifest, current semver.Version, executable string) error {
	next, err := semver.Parse(manifest.Version)
	if err != nil {
		return fmt.Errorf("invalid update version %q: %w", manifest.Version, err)
	}
	if !next.GT(current) {
		return fmt.Errorf("version %v is not newer than %v", next, current)
	}
	// UncompressCommand passes files of an unknown format through unchanged.
	if !strings.HasSuffix(manifest.Name, ".zip") {
		return fmt.Errorf("unsupported update archive %q", manifest.Name)
	}
	archive, err := receiveUpdateArchive(stream, manifest)
	if err != nil {
		return err
	}
	name := binaryName
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	binary, err := selfupdate.UncompressCommand(bytes.NewReader(archive), manifest.Name, name)
	if err != nil {
		return err
	}
	if closer, ok := binary.(io.Closer); ok {
		defer closer.Close()
	}
	buffered := bufio.NewReader(binary)
	if _, err := buffered.Peek(1); err != nil {
		return fmt.Errorf("empty or unreadable agent binary: %w", err)
	}
	limited := http.MaxBytesReader(nil, io.NopCloser(buffered), maxUpdateBinarySize)
	err = update.Apply(limited, update.Options{TargetPath: executable})
	if err == nil {
		return nil
	}
	// go-update can leave its staging file on write or rename failure.
	// Keep the backup intact if restoring the previous executable failed.
	staging := filepath.Join(filepath.Dir(executable), "."+filepath.Base(executable)+".new")
	if info, statErr := os.Lstat(staging); statErr == nil && info.Mode().IsRegular() {
		if removeErr := os.Remove(staging); removeErr != nil {
			printf("清理更新文件失败: %v", removeErr)
		}
	}
	if rollbackErr := update.RollbackError(err); rollbackErr != nil {
		return fmt.Errorf("%w; the previous binary could not be restored: %w", err, rollbackErr)
	}
	return err
}

func receiveUpdateArchive(stream fsTransferStream, manifest model.AgentUpdateManifest) ([]byte, error) {
	if manifest.Size < 0 || manifest.Size > maxUpdateArchiveSize {
		return nil, fmt.Errorf("update archive of %d bytes is not accepted", manifest.Size)
	}
	var archive bytes.Buffer
	for int64(archive.Len()) < manifest.Size {
		chunk, err := recvUpdateFrame(stream)
		if err != nil {
			return nil, fmt.Errorf("receive update archive: %w", err)
		}
		archive.Write(chunk)
	}
	sum := sha256.Sum256(archive.Bytes())
	if int64(archive.Len()) != manifest.Size || !strings.EqualFold(hex.EncodeToString(sum[:]), manifest.SHA256) {
		return nil, errors.New("update archive does not match its checksum")
	}
	return archive.Bytes(), nil
}

// recvUpdateFrame skips the empty frames that keep the stream alive.
func recvUpdateFrame(stream fsTransferStream) ([]byte, error) {
	for {
		message, err := stream.Recv()
		if err != nil {
			return nil, err
		}
		if data := message.GetData(); len(data) > 0 {
			return data, nil
		}
	}
}

func sendUpdateMessage(stream ioStreamSender, message any) error {
	frame, err := json.Marshal(message)
	if err != nil {
		return err
	}
	return stream.Send(&pb.IOStreamData{Data: frame})
}

func updateErrorText(err error) string {
	text := err.Error()
	if len(text) > maxUpdateErrorLength {
		text = strings.ToValidUTF8(text[:maxUpdateErrorLength], "") + "..."
	}
	return text
}
