package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nezhahq/agent/model"
	pb "github.com/nezhahq/agent/proto"
)

func TestMCPEncodedRepliesFitTaskStream(t *testing.T) {
	for _, payload := range []any{model.FsReadResult{Content: strings.Repeat("\x00", mcpFsReadDefaultMax)}, model.ExecResult{Stdout: strings.Repeat("\x01", mcpExecAbsoluteMaxOutput), Stderr: strings.Repeat("\x02", mcpExecAbsoluteMaxOutput)}} {
		result := &pb.TaskResult{}
		mcpReply(result, payload)
		if len(result.Data) >= 4<<20 {
			t.Errorf("encoded %T reply exceeds task stream limit: %d", payload, len(result.Data))
			continue
		}
		var response struct {
			Error string `json:"error"`
		}
		unmarshalResult(t, result, &response)
		if response.Error == "" {
			t.Error("oversized result did not report an error")
		}
	}
}

func TestMCPPathResourceLimits(t *testing.T) {
	if _, err := resolveFsPath(filepath.Join(t.TempDir(), strings.Repeat("part/", 20000), "data")); err == nil {
		t.Error("accepted an unbounded path")
	}
	for _, name := range []string{`\??\C:\dir\file:stream`, `\??\UNC\host\share\file:stream`} {
		if !hasWindowsADSSuffix(name) {
			t.Errorf("accepted NT stream %q", name)
		}
	}
}

func TestMCPReadBinaryDoesNotSilentlyChangeContent(t *testing.T) {
	target := filepath.Join(t.TempDir(), "data.bin")
	if err := os.WriteFile(target, []byte{0xff}, 0600); err != nil {
		t.Fatal(err)
	}
	for _, encoding := range []string{"utf8", "base64"} {
		var result pb.TaskResult
		handleFsReadTaskWithConfig(taskFeatureGates{}, &pb.Task{Data: mustJSON(t, model.FsReadRequest{Path: target, Encoding: encoding})}, &result)
		var payload model.FsReadResult
		unmarshalResult(t, &result, &payload)
		if encoding == "utf8" && (!strings.Contains(payload.Error, "base64") || payload.Content != "") {
			t.Fatal("lossy UTF-8 read was not rejected")
		}
		if encoding == "base64" && (payload.Error != "" || payload.Content != "/w==" || payload.Size != 1) {
			t.Fatalf("binary read: %+v", payload)
		}
	}
}

type canceledUploadStream struct {
	ctx    context.Context
	cancel context.CancelFunc
	final  string
}

func (s *canceledUploadStream) Context() context.Context      { return s.ctx }
func (s *canceledUploadStream) Send(d *pb.IOStreamData) error { s.final = string(d.Data); return nil }
func (s *canceledUploadStream) Recv() (*pb.IOStreamData, error) {
	s.cancel()
	return &pb.IOStreamData{Data: []byte("new")}, nil
}
func TestMCPUploadCanceledBeforeCommit(t *testing.T) {
	target := filepath.Join(t.TempDir(), "data")
	if err := os.WriteFile(target, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stream := &canceledUploadStream{ctx: ctx, cancel: cancel}
	fsTransferUpload(stream, &model.FsTransferRequest{Path: target, Size: 3})
	if data, err := os.ReadFile(target); err != nil || string(data) != "old" || !strings.HasPrefix(stream.final, "NZTE") {
		t.Fatalf("after cancellation: %q, %v, %q", data, err, stream.final)
	}
}
