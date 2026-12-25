package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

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

	updated, err := receiveDashboardUpdate(stream, taskFeatureGates{}, executable)
	if err != nil || !updated {
		t.Fatalf("updated=%v err=%v", updated, err)
	}
	requireExecutable(t, executable, "new binary")
	if len(stream.sent) != 2 {
		t.Fatalf("sent %q, want a request and a result", stream.sent)
	}
	request := decodeUpdateFrame[model.AgentUpdateRequest](t, stream.sent[0])
	if want := (model.AgentUpdateRequest{Version: "2.12.3", OS: runtime.GOOS, Arch: runtime.GOARCH, Repo: "someone/fork"}); request != want {
		t.Fatalf("request = %+v, want %+v", request, want)
	}
	if result := decodeUpdateFrame[model.AgentUpdateResult](t, stream.sent[1]); result.Error != "" {
		t.Fatalf("result = %+v", result)
	}

	// The next update must not find this one still holding the locks.
	if _, finish, err := beginDashboardUpdate(taskFeatureGates{}, executable); err != nil {
		t.Fatalf("locks were not released: %v", err)
	} else {
		finish()
	}
}

func TestDashboardUpdateKeepsBinaryWhenReleaseIsUnusable(t *testing.T) {
	good := updateArchive(t, agentBinaryName(), []byte("new binary"))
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
		"agent not inside":  {manifestFor("2.13.0", otherFile), otherFile, "not found"},
		"corrupt archive":   {manifestFor("2.13.0", []byte("not a zip")), []byte("not a zip"), "zip"},
	} {
		t.Run(name, func(t *testing.T) {
			executable := installedAgent(t, "2.12.3")
			stream := &scriptedUpdateStream{frames: updateFrames(t, test.manifest, test.archive)}
			updated, err := receiveDashboardUpdate(stream, taskFeatureGates{}, executable)
			if updated || err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("updated=%v err=%v, want an error about %q", updated, err, test.want)
			}
			requireExecutable(t, executable, "old binary")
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
			updated, err := receiveDashboardUpdate(stream, taskFeatureGates{}, executable)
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
		gates   taskFeatureGates
		version string
		busy    bool
		want    string
	}{
		"force update disabled": {gates: taskFeatureGates{disableForceUpdate: true}, version: "2.12.3", want: "disable_force_update"},
		"commands disabled":     {gates: taskFeatureGates{disableCommandExecute: true}, version: "2.12.3", want: "disable_command_execute"},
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
			updated, err := receiveDashboardUpdate(stream, test.gates, executable)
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

	if handleDashboardUpgradeTask(t.Context(), taskFeatureGates{}, &pb.Task{Data: `{"stream_id":""}`}) || len(stream.sent) != 0 {
		t.Fatal("a task without a stream must be ignored")
	}
	if !handleDashboardUpgradeTask(t.Context(), taskFeatureGates{}, &pb.Task{Data: `{"stream_id":"stream-1"}`}) {
		t.Fatal("an installed update must request a restart")
	}
	requireExecutable(t, executablePath, "new binary")
	if string(stream.sent[0]) != "\xff\x05\xff\x05stream-1" || !stream.closed || len(stream.frames) != 0 {
		t.Fatalf("hello=%q closed=%v undrained=%d", stream.sent[0], stream.closed, len(stream.frames))
	}
}
