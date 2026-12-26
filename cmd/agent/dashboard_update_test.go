package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"

	"github.com/nezhahq/agent/model"
	pb "github.com/nezhahq/agent/proto"
)

// scriptedUpdateStream plays the dashboard: it hands out frames in order, ends
// the stream after the last one, and records what the agent sent.
type scriptedUpdateStream struct {
	pb.NezhaService_IOStreamClient
	frames [][]byte
	sent   [][]byte
	closed bool
}

func (s *scriptedUpdateStream) Send(message *pb.IOStreamData) error {
	s.sent = append(s.sent, slices.Clone(message.GetData()))
	return nil
}

func (s *scriptedUpdateStream) Recv() (*pb.IOStreamData, error) {
	if len(s.frames) == 0 {
		return nil, io.EOF
	}
	frame := s.frames[0]
	s.frames = s.frames[1:]
	return &pb.IOStreamData{Data: frame}, nil
}

func (s *scriptedUpdateStream) CloseSend() error { s.closed = true; return nil }

func (*scriptedUpdateStream) Context() context.Context { return context.Background() }

func decodeUpdateFrame[T any](t *testing.T, frame []byte) (message T) {
	t.Helper()
	if err := json.Unmarshal(frame, &message); err != nil {
		t.Fatalf("frame %q: %v", frame, err)
	}
	return message
}

func updateArchive(t *testing.T, name string, binary []byte) []byte {
	t.Helper()
	var buffer bytes.Buffer
	archive := zip.NewWriter(&buffer)
	file, err := archive.Create(name)
	if err == nil {
		_, err = file.Write(binary)
	}
	if err == nil {
		err = archive.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func agentBinaryName() string {
	if runtime.GOOS == "windows" {
		return binaryName + ".exe"
	}
	return binaryName
}

func manifestFor(version string, archive []byte) model.AgentUpdateManifest {
	sum := sha256.Sum256(archive)
	return model.AgentUpdateManifest{
		Version: version, Name: "nezha-agent_test.zip", Size: int64(len(archive)), SHA256: hex.EncodeToString(sum[:]),
	}
}

func updateFrames(t *testing.T, manifest model.AgentUpdateManifest, archive []byte) [][]byte {
	t.Helper()
	header, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	// Empty frames are keepalives and may arrive anywhere.
	frames := [][]byte{{}, header, {}}
	for chunk := range slices.Chunk(archive, 7) {
		frames = append(frames, chunk, []byte{})
	}
	return frames
}

// installedAgent writes a stand-in for the running executable and sets the
// version this process claims to be.
func installedAgent(t *testing.T, current string) string {
	t.Helper()
	previousVersion, previousRepo := version, updateRepo
	t.Cleanup(func() { updateInProgress.Store(false) })
	version = current
	t.Cleanup(func() { version, updateRepo = previousVersion, previousRepo })
	executable := filepath.Join(t.TempDir(), agentBinaryName())
	if err := os.WriteFile(executable, []byte("old binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	return executable
}

func requireExecutable(t *testing.T, executable, want string) {
	t.Helper()
	got, err := os.ReadFile(executable)
	if err != nil || string(got) != want {
		t.Fatalf("executable = %q, %v; want %q", got, err, want)
	}
}

func TestDashboardUpdateInstallsNewerRelease(t *testing.T) {
	executable := installedAgent(t, "2.12.3")
	updateRepo = " someone/fork "
	archive := updateArchive(t, agentBinaryName(), []byte("new binary"))
	stream := &scriptedUpdateStream{frames: updateFrames(t, manifestFor("2.13.0", archive), archive)}

	updated, err := receiveDashboardUpdate(stream, &model.AgentConfig{UseAtomGitToUpgrade: true}, executable)
	if err != nil || !updated {
		t.Fatalf("updated=%v err=%v", updated, err)
	}
	requireExecutable(t, executable, "new binary")
	if len(stream.sent) != 2 {
		t.Fatalf("sent %q, want a request and a result", stream.sent)
	}
	request := decodeUpdateFrame[model.AgentUpdateRequest](t, stream.sent[0])
	if want := (model.AgentUpdateRequest{Version: "2.12.3", OS: runtime.GOOS, Arch: runtime.GOARCH, Source: "github", Repo: "someone/fork"}); request != want {
		t.Fatalf("request = %+v, want %+v", request, want)
	}
	if result := decodeUpdateFrame[model.AgentUpdateResult](t, stream.sent[1]); result != (model.AgentUpdateResult{Installed: true, Version: "2.13.0"}) {
		t.Fatalf("result = %+v", result)
	}

	// Until exit, both manual and scheduled updates must observe the installed release.
	if !updateInProgress.Load() || doSelfUpdate(updateConfigTuple{}, false) {
		t.Fatal("a self-update was admitted before restart")
	}
}

func TestDashboardUpdateKeepsBinaryWhenReleaseIsUnusable(t *testing.T) {
	good := updateArchive(t, agentBinaryName(), []byte("new binary"))
	empty := updateArchive(t, agentBinaryName(), nil)
	otherFile := updateArchive(t, "README.md", []byte("not the agent"))
	valid := manifestFor("2.13.0", good)
	with := func(change func(*model.AgentUpdateManifest)) model.AgentUpdateManifest {
		manifest := valid
		change(&manifest)
		return manifest
	}
	for name, test := range map[string]struct {
		manifest model.AgentUpdateManifest
		archive  []byte
		want     string
	}{
		"same version":      {manifestFor("2.12.3", good), good, "not newer"},
		"older version":     {manifestFor("2.12.2", good), good, "not newer"},
		"invalid version":   {manifestFor("latest", good), good, "invalid update version"},
		"checksum mismatch": {with(func(m *model.AgentUpdateManifest) { m.SHA256 = strings.Repeat("0", 64) }), good, "checksum"},
		"missing checksum":  {with(func(m *model.AgentUpdateManifest) { m.SHA256 = "" }), good, "checksum"},
		"truncated":         {valid, good[:len(good)-1], "receive update archive"},
		"longer than told":  {with(func(m *model.AgentUpdateManifest) { m.Size-- }), good, "checksum"},
		"too large":         {with(func(m *model.AgentUpdateManifest) { m.Size = maxUpdateArchiveSize + 1 }), nil, "not accepted"},
		"negative size":     {with(func(m *model.AgentUpdateManifest) { m.Size = -1 }), nil, "not accepted"},
		"not an archive":    {with(func(m *model.AgentUpdateManifest) { m.Name = "nezha-agent" }), good, "unsupported update archive"},
		"empty executable":  {manifestFor("2.13.0", empty), empty, "empty"},
		"agent not inside":  {manifestFor("2.13.0", otherFile), otherFile, "not found"},
		"corrupt archive":   {manifestFor("2.13.0", []byte("not a zip")), []byte("not a zip"), "zip"},
	} {
		t.Run(name, func(t *testing.T) {
			executable := installedAgent(t, "2.12.3")
			stream := &scriptedUpdateStream{frames: updateFrames(t, test.manifest, test.archive)}
			updated, err := receiveDashboardUpdate(stream, &model.AgentConfig{}, executable)
			if updated || err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("updated=%v err=%v, want an error about %q", updated, err, test.want)
			}
			requireExecutable(t, executable, "old binary")
			if updateInProgress.Load() {
				t.Fatal("an installation failure blocked retries")
			}
			if len(stream.sent) != 2 || decodeUpdateFrame[model.AgentUpdateResult](t, stream.sent[1]).Error == "" {
				t.Fatalf("the dashboard must learn the reason, sent %q", stream.sent)
			}
		})
	}
}

func TestDashboardUpdateWithoutArchive(t *testing.T) {
	for name, test := range map[string]struct {
		manifest model.AgentUpdateManifest
		want     string
	}{
		"up to date":       {model.AgentUpdateManifest{Version: "2.12.3"}, ""},
		"dashboard failed": {model.AgentUpdateManifest{Error: "no release"}, "no release"},
	} {
		t.Run(name, func(t *testing.T) {
			executable := installedAgent(t, "2.12.3")
			stream := &scriptedUpdateStream{frames: updateFrames(t, test.manifest, nil)}
			updated, err := receiveDashboardUpdate(stream, &model.AgentConfig{}, executable)
			if updated || (test.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), test.want)) {
				t.Fatalf("updated=%v err=%v", updated, err)
			}
			requireExecutable(t, executable, "old binary")
			if len(stream.sent) != 1 {
				t.Fatalf("nothing follows such a manifest, sent %q", stream.sent)
			}
		})
	}
}

// Refusals must reach the dashboard before it sends anything, and must not
// reveal more than the reason.
func TestDashboardUpdateRefusals(t *testing.T) {
	for name, test := range map[string]struct {
		config  model.AgentConfig
		version string
		busy    bool
		want    string
	}{
		"force update disabled": {config: model.AgentConfig{DisableForceUpdate: true}, version: "2.12.3", want: "disable_force_update"},
		"auto update disabled":  {config: model.AgentConfig{DisableAutoUpdate: true}, version: "2.12.3", want: "disable_auto_update"},
		"commands disabled":     {config: model.AgentConfig{DisableCommandExecute: true}, version: "2.12.3", want: "disable_command_execute"},
		"unversioned build":     {version: "", want: "unknown agent version"},
		"update in progress":    {version: "2.12.3", busy: true, want: "in progress"},
	} {
		t.Run(name, func(t *testing.T) {
			executable := installedAgent(t, test.version)
			if test.busy {
				updateInProgress.Store(true)
				t.Cleanup(func() { updateInProgress.Store(false) })
			}
			archive := updateArchive(t, agentBinaryName(), []byte("new binary"))
			stream := &scriptedUpdateStream{frames: updateFrames(t, manifestFor("2.13.0", archive), archive)}
			updated, err := receiveDashboardUpdate(stream, &test.config, executable)
			if updated || err == nil {
				t.Fatalf("updated=%v err=%v", updated, err)
			}
			requireExecutable(t, executable, "old binary")
			if len(stream.sent) != 1 {
				t.Fatalf("sent %q, want only the refusal", stream.sent)
			}
			request := decodeUpdateFrame[model.AgentUpdateRequest](t, stream.sent[0])
			if !strings.Contains(request.Error, test.want) || request.Version != "" {
				t.Fatalf("refusal = %+v, want a reason about %q", request, test.want)
			}
			if updateInProgress.Load() != test.busy {
				t.Fatal("a refused update changed the update lock")
			}
		})
	}
}

type scriptedUpdateClient struct {
	pb.NezhaServiceClient
	stream pb.NezhaService_IOStreamClient
}

func (c *scriptedUpdateClient) IOStream(context.Context, ...grpc.CallOption) (pb.NezhaService_IOStreamClient, error) {
	return c.stream, nil
}

func TestDashboardUpgradeTaskAttachesAndRequestsRestart(t *testing.T) {
	previousClient, previousExecutable := client, executablePath
	t.Cleanup(func() { client, executablePath = previousClient, previousExecutable })
	executablePath = installedAgent(t, "2.12.3")
	archive := updateArchive(t, agentBinaryName(), []byte("new binary"))
	stream := &scriptedUpdateStream{frames: updateFrames(t, manifestFor("2.13.0", archive), archive)}
	client = &scriptedUpdateClient{stream: stream}

	if handleDashboardUpgradeTask(t.Context(), &model.AgentConfig{}, &pb.Task{Data: `{"stream_id":""}`}) || len(stream.sent) != 0 {
		t.Fatal("a task without a stream must be ignored")
	}
	if !handleDashboardUpgradeTask(t.Context(), &model.AgentConfig{}, &pb.Task{Data: `{"stream_id":"stream-1"}`}) {
		t.Fatal("an installed update must request a restart")
	}
	requireExecutable(t, executablePath, "new binary")
	if string(stream.sent[0]) != "\xff\x05\xff\x05stream-1" || !stream.closed || len(stream.frames) != 0 {
		t.Fatalf("hello=%q closed=%v undrained=%d", stream.sent[0], stream.closed, len(stream.frames))
	}
}

type closingUpgradeStream struct {
	*scriptedUpdateStream
	closing chan struct{}
	proceed chan struct{}
}

func (s *closingUpgradeStream) Recv() (*pb.IOStreamData, error) {
	if s.closed && len(s.frames) == 0 {
		close(s.closing)
		<-s.proceed
	}
	return s.scriptedUpdateStream.Recv()
}

func TestDashboardUpdateKeepsNewerReleaseUntilRestart(t *testing.T) {
	prevClient, prevExecutable := client, executablePath
	t.Cleanup(func() { client, executablePath = prevClient, prevExecutable })
	executablePath = installedAgent(t, "2.12.4")
	makeDelivery := func(v string) *scriptedUpdateStream {
		archive := updateArchive(t, agentBinaryName(), []byte(v))
		return &scriptedUpdateStream{frames: updateFrames(t, manifestFor(v, archive), archive)}
	}
	closingStream := &closingUpgradeStream{scriptedUpdateStream: makeDelivery("2.14.0"), closing: make(chan struct{}), proceed: make(chan struct{})}
	client = &scriptedUpdateClient{stream: closingStream}
	result := make(chan bool, 1)
	go func() {
		result <- handleDashboardUpgradeTask(t.Context(), &model.AgentConfig{}, &pb.Task{Data: `{"stream_id":"pending-restart"}`})
	}()
	select {
	case <-closingStream.closing:
	case <-time.After(4 * time.Second):
		close(closingStream.proceed)
		t.Fatal("never began closing")
	}
	before, errBefore := os.ReadFile(executablePath)
	client = &scriptedUpdateClient{stream: makeDelivery("2.13.0")}
	second := handleDashboardUpgradeTask(t.Context(), &model.AgentConfig{}, &pb.Task{Data: `{"stream_id":"retry"}`})
	close(closingStream.proceed)
	first := <-result
	after, errAfter := os.ReadFile(executablePath)
	if !first || second || errBefore != nil || errAfter != nil || string(before) != "2.14.0" || string(after) != "2.14.0" {
		t.Errorf("first restart=%v, second restart=%v, before=%q, after=%q", first, second, before, after)
	}
}

func TestDashboardUpdateUsesTaskSnapshot(t *testing.T) {
	restoreRuntimeConfigSnapshot(t)
	previousClient, previousExecutable := client, executablePath
	t.Cleanup(func() { client, executablePath = previousClient, previousExecutable })
	for _, commands := range []bool{false, true} {
		for _, force := range []bool{false, true} {
			for _, automatic := range []bool{false, true} {
				t.Run(fmt.Sprintf("commands=%t/force=%t/automatic=%t", commands, force, automatic), func(t *testing.T) {
					executablePath = installedAgent(t, "2.12.4")
					updateRepo = ""
					config := model.AgentConfig{DisableCommandExecute: commands, DisableForceUpdate: force, DisableAutoUpdate: automatic, UseAtomGitToUpgrade: true}
					publishRuntimeConfig(config)
					stream := &scriptedUpdateStream{frames: updateFrames(t, model.AgentUpdateManifest{Version: "2.12.4"}, nil)}
					client = &scriptedUpdateClient{stream: stream}
					doTaskWithContext(t.Context(), &pb.Task{Type: model.TaskTypeUpgradeFromDashboard, Data: `{"stream_id":"update-policy"}`})
					if len(stream.sent) != 2 || !stream.closed {
						t.Fatalf("frames=%d closed=%t", len(stream.sent), stream.closed)
					}
					req := decodeUpdateFrame[model.AgentUpdateRequest](t, stream.sent[1])
					if commands || force || automatic {
						if !(commands && strings.Contains(req.Error, "disable_command_execute") ||
							force && strings.Contains(req.Error, "disable_force_update") ||
							automatic && strings.Contains(req.Error, "disable_auto_update")) || req.Version != "" || req.OS != "" || req.Arch != "" || req.Source != "" || req.Repo != "" {
							t.Fatalf("commands=%t force=%t automatic=%t: expected refusal, got %+v", commands, force, automatic, req)
						}
					} else if req.Error != "" || req.Source != "atomgit" || req.Repo != atomGitUpdateRepo || req.Version != "2.12.4" {
						t.Fatalf("unexpected update source: %+v", req)
					}
					requireExecutable(t, executablePath, "old binary")
					archive := updateArchive(t, agentBinaryName(), []byte("replacement"))
					installation := &scriptedUpdateStream{frames: updateFrames(t, manifestFor("2.13.0", archive), archive)}
					updated, err := receiveDashboardUpdate(installation, &config, executablePath)
					if commands || force || automatic {
						if updated || err == nil || len(installation.sent) != 1 {
							t.Fatalf("expected rejection before installation, got updated=%t err=%v", updated, err)
						}
						requireExecutable(t, executablePath, "old binary")
					} else {
						if !updated || err != nil {
							t.Fatalf("expected installation, got updated=%t err=%v", updated, err)
						}
						requireExecutable(t, executablePath, "replacement")
					}
				})
			}
		}
	}
}

func TestDashboardUpdateCleansStagingFileAndAllowsRetry(t *testing.T) {
	executable := installedAgent(t, "2.12.4")
	// Prevent the backup rename, after go-update has staged the new program.
	backup := filepath.Join(filepath.Dir(executable), "."+filepath.Base(executable)+".old")
	if err := os.Mkdir(backup, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backup, "occupied"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	archive := updateArchive(t, agentBinaryName(), []byte("new binary"))
	install := func() (bool, error) {
		stream := &scriptedUpdateStream{frames: updateFrames(t, manifestFor("2.13.0", archive), archive)}
		return receiveDashboardUpdate(stream, &model.AgentConfig{}, executable)
	}
	if updated, err := install(); updated || err == nil {
		t.Fatalf("unexpected install: %t %v", updated, err)
	}
	requireExecutable(t, executable, "old binary")
	if _, err := os.Stat(filepath.Join(filepath.Dir(executable), "."+filepath.Base(executable)+".new")); !os.IsNotExist(err) {
		t.Fatalf("staging file remains: %v", err)
	}
	if err := os.RemoveAll(backup); err != nil {
		t.Fatal(err)
	}
	if updated, err := install(); !updated || err != nil {
		t.Fatalf("retry: %t %v", updated, err)
	}
	requireExecutable(t, executable, "new binary")
}

type lostUpdateReceiptStream struct{ *scriptedUpdateStream }

func (s *lostUpdateReceiptStream) Send(message *pb.IOStreamData) error {
	if len(s.sent) == 1 {
		return io.ErrClosedPipe
	}
	return s.scriptedUpdateStream.Send(message)
}

func TestDashboardUpdateStillRestartsWhenReceiptIsLost(t *testing.T) {
	executable := installedAgent(t, "2.12.4")
	archive := updateArchive(t, agentBinaryName(), []byte("new binary"))
	stream := &lostUpdateReceiptStream{&scriptedUpdateStream{frames: updateFrames(t, manifestFor("2.13.0", archive), archive)}}
	updated, err := receiveDashboardUpdate(stream, &model.AgentConfig{}, executable)
	if !updated || err != nil || !updateInProgress.Load() || len(stream.sent) != 1 {
		t.Fatalf("restart=%t err=%v frames=%d", updated, err, len(stream.sent))
	}
	requireExecutable(t, executable, "new binary")
}
