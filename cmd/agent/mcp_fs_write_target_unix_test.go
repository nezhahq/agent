//go:build unix

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/nezhahq/agent/model"
	pb "github.com/nezhahq/agent/proto"
)

func TestMCPWritersKeepDirectoryAliasesButRefuseFinalSymlinks(t *testing.T) {
	for _, upload := range []bool{false, true} {
		name := "write"
		if upload {
			name = "upload"
		}
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			parent := filepath.Join(root, "directory")
			if err := os.Mkdir(parent, 0o700); err != nil {
				t.Fatal(err)
			}
			alias := filepath.Join(root, "directory-alias")
			if err := os.Symlink(parent, alias); err != nil {
				t.Fatal(err)
			}
			regular := filepath.Join(parent, "regular.txt")
			if err := os.WriteFile(regular, []byte("original"), 0o600); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(parent, "file-alias")
			if err := os.Symlink(regular, link); err != nil {
				t.Fatal(err)
			}
			write := func(target string) bool {
				t.Helper()
				if upload {
					stream := &mcpWriteTargetTestStream{payload: []byte("updated")}
					fsTransferUpload(stream, &model.FsTransferRequest{Path: target, Size: int64(len(stream.payload))})
					return bytes.HasPrefix(stream.final, model.MCPFsXferMagicOK)
				}
				body, err := json.Marshal(model.FsWriteRequest{Path: target, Content: "updated"})
				if err != nil {
					t.Fatal(err)
				}
				var result pb.TaskResult
				handleFsWriteTaskWithConfig(taskFeatureGates{}, &pb.Task{Data: string(body)}, &result)
				var payload model.FsWriteResult
				unmarshalResult(t, &result, &payload)
				return payload.Error == ""
			}
			if write(filepath.Join(alias, "file-alias")) {
				t.Error("writing a final symlink reported success")
			}
			if got, err := os.Readlink(link); err != nil || got != regular {
				t.Errorf("final symlink was altered: %q, %v", got, err)
			}
			if got, err := os.ReadFile(regular); err != nil || string(got) != "original" {
				t.Fatalf("regular file after refused write = %q, %v", got, err)
			}
			if !write(filepath.Join(alias, "regular.txt")) {
				t.Fatal("writing through a stable parent directory alias failed")
			}
			if got, err := os.ReadFile(regular); err != nil || string(got) != "updated" {
				t.Fatalf("regular file after successful write = %q, %v", got, err)
			}
			requireFileMode(t, regular, 0o600)
		})
	}
}

func TestMCPUploadUsesOriginalDirectoryThroughoutReceive(t *testing.T) {
	root := t.TempDir()
	parent := filepath.Join(root, "incoming")
	moved := filepath.Join(root, "received")
	if err := os.Mkdir(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	stream := &mcpWriteTargetTestStream{payload: []byte("contents"), beforeReceive: func() {
		if err := os.Rename(parent, moved); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(parent, 0o700); err != nil {
			t.Fatal(err)
		}
	}}
	fsTransferUpload(stream, &model.FsTransferRequest{Path: filepath.Join(parent, "report"), Size: int64(len(stream.payload))})
	if !bytes.HasPrefix(stream.final, model.MCPFsXferMagicOK) {
		t.Errorf("upload failed: %q", stream.final)
	}
	if content, err := os.ReadFile(filepath.Join(moved, "report")); err != nil || !bytes.Equal(content, stream.payload) {
		t.Errorf("original destination: %q, %v", content, err)
	}
	for dir, count := range map[string]int{parent: 0, moved: 1} {
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != count {
			t.Errorf("unexpected directory contents: %v, %v", entries, err)
		}
	}
}

func TestMCPUploadRechecksIfMatchAndCleansUp(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "settings")
	if err := os.WriteFile(target, []byte("before"), 0o600); err != nil {
		t.Fatal(err)
	}
	stream := &mcpWriteTargetTestStream{payload: []byte("update"), beforeReceive: func() {
		if err := os.WriteFile(target, []byte("concurrent"), 0o600); err != nil {
			t.Fatal(err)
		}
	}}
	fsTransferUpload(stream, &model.FsTransferRequest{Path: target, Size: int64(len(stream.payload)), IfMatchSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("before")))})
	if !bytes.Contains(stream.final, []byte("if_match precondition failed")) {
		t.Fatalf("expected conflict, got %q", stream.final)
	}
	if content, err := os.ReadFile(target); err != nil || string(content) != "concurrent" {
		t.Fatalf("concurrent edit: %q, %v", content, err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Fatalf("unexpected directory contents after conflict: %v, %v", entries, err)
	}
}

func TestMCPIfMatchRejectsFilesAboveTransferLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "archive")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, model.MCPFsTransferMaxSize+1); err != nil {
		t.Fatal(err)
	}
	stream := &mcpWriteTargetTestStream{}
	fsTransferUpload(stream, &model.FsTransferRequest{Path: path, IfMatchSHA256: fmt.Sprintf("%x", sha256.Sum256(nil))})
	if !bytes.Contains(stream.final, []byte("exceeds")) {
		t.Fatalf("expected size refusal, got %q", stream.final)
	}
	if info, err := os.Stat(path); err != nil || info.Size() != model.MCPFsTransferMaxSize+1 {
		t.Fatalf("oversized file was altered: %v, %v", info, err)
	}
}

type mcpWriteTargetTestStream struct {
	beforeReceive func()
	payload       []byte
	final         []byte
}

func (s *mcpWriteTargetTestStream) Send(frame *pb.IOStreamData) error {
	s.final = bytes.Clone(frame.GetData())
	return nil
}

func (s *mcpWriteTargetTestStream) Recv() (*pb.IOStreamData, error) {
	if s.beforeReceive != nil {
		s.beforeReceive()
		s.beforeReceive = nil
	}
	return &pb.IOStreamData{Data: s.payload}, nil
}
