package main

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nezhahq/agent/model"
	"github.com/nezhahq/agent/pkg/dockerdiscovery"
	pb "github.com/nezhahq/agent/proto"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
)

func TestDockerEvidenceAfterEmptyAndFailedScans(t *testing.T) {
	s := dockerSender{epoch: 1}
	now := time.Unix(100, 0)
	empty := []dockerdiscovery.Container{}
	report := func(rows []dockerdiscovery.Container) *pb.DockerReport {
		now = now.Add(time.Second)
		frame := reportFrame(t, s.sample(rows, now, false))
		if frame.Sampled != now.Unix() {
			t.Fatal("missing sample time")
		}
		return frame
	}
	first := report(empty)
	if !first.Full || first.Epoch != 1 {
		t.Fatal("missing initial coverage")
	}
	row := dockerdiscovery.Container{ID: strings.Repeat("a", 64), Name: "web", State: "running"}
	for _, history := range []string{"102", "102 103", "102 103 104"} {
		row.Restarts = history
		step := report([]dockerdiscovery.Container{row})
		if step.Full || len(step.Rows) != 1 || step.Rows[0].Restarts != history {
			t.Fatal("lost restart delta")
		}
	}
	if s.sample(nil, now, false).Successful {
		t.Fatal("failed scan treated as a success")
	}
	row.Restarts = ""
	if next := report([]dockerdiscovery.Container{row}); !next.Full || next.Epoch <= first.Epoch {
		t.Fatal("recovered inventory reused old coverage")
	}
	if removed := report(empty); removed.Full || len(removed.Removed) != 1 {
		t.Fatal("missing removal")
	}
	row.Image = strings.Repeat("x", 513<<10)
	r := s.sample([]dockerdiscovery.Container{row}, now, false)
	var limit pb.DockerReport
	if r.Successful || proto.Unmarshal(r.Payload, &limit) != nil || limit.Failure != "limit" {
		t.Fatal("oversized report must signal incomplete coverage")
	}
}

func TestDockerOptOutAndLateSocket(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Docker discovery runs on Linux")
	}
	old := runtimeConfigSnapshot.Load()
	defer runtimeConfigSnapshot.Store(old)
	for _, key := range []string{"NDM_DOCKER_SOCKET", "NDM_DOCKER_PROXY"} {
		t.Setenv(key, "")
		os.Unsetenv(key)
	}
	publishRuntimeConfig(model.AgentConfig{})
	if discoverySocket() != defaultDockerSocket {
		t.Fatal("default socket must be offered even before the daemon starts")
	}
	// Use a temporary Unix listener, never the host's default socket.
	socket := filepath.Join(t.TempDir(), "late.sock")
	t.Setenv("NDM_DOCKER_SOCKET", socket)
	offer := dockerOffer{socket: discoverySocket(), protected: true, header: metadata.Pairs(dockerCapability, "2", "nezha-docker-control", "1")}
	if !controlEnabled(offer) {
		t.Fatal("missing negotiation")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	mode := make(chan bool, 2)
	go dockerdiscovery.Watch(ctx, offer.socket, mode, nil)
	wait := func(want bool) {
		t.Helper()
		select {
		case up := <-mode:
			if up != want {
				t.Fatal(up)
			}
		case <-ctx.Done():
			t.Fatal("watch did not retry")
		}
	}
	wait(false)
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/events" {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			return
		}
		w.Write([]byte("[]"))
	})}
	go server.Serve(listener)
	defer server.Close()
	wait(true)
	if rows, err := dockerdiscovery.List(ctx, offer.socket); err != nil || rows == nil {
		t.Fatal("socket did not become usable", err)
	}
	t.Setenv("NDM_DOCKER_PROXY", socket+".missing")
	if rows, err := dockerdiscovery.List(ctx, discoverySocket()); err == nil || rows != nil || controlEnabled(offer) {
		t.Fatal("missing proxy fell back to raw socket")
	}
	os.Unsetenv("NDM_DOCKER_PROXY")
	publishRuntimeConfig(model.AgentConfig{DisableDockerControl: true})
	if controlEnabled(offer) || discoverySocket() != socket {
		t.Fatal("read-only mode")
	}
	publishRuntimeConfig(model.AgentConfig{DisableDocker: true})
	if controlEnabled(offer) || discoverySocket() != "" {
		t.Fatal("full opt-out")
	}
}

type controlStream struct {
	pb.NezhaService_RequestTaskClient
	ctx     context.Context
	replies chan *pb.DockerResponse
}

func (s controlStream) Context() context.Context { return s.ctx }
func (s controlStream) CloseSend() error         { return nil }
func (s controlStream) Send(r *pb.TaskResult) error {
	if r.Type == controlType {
		var reply pb.DockerResponse
		if err := proto.Unmarshal(r.Payload, &reply); err != nil {
			return err
		}
		s.replies <- &reply
	}
	return nil
}

func TestDockerRecoveryDoesNotBlockReconnect(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip()
	}
	old := runtimeConfigSnapshot.Load()
	defer runtimeConfigSnapshot.Store(old)
	publishRuntimeConfig(model.AgentConfig{})
	t.Setenv("NDM_DOCKER_PROXY", "")
	os.Unsetenv("NDM_DOCKER_PROXY")
	sock := filepath.Join(t.TempDir(), "ctl")
	t.Setenv("NDM_DOCKER_SOCKET", sock)
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	id := strings.Repeat("a", 64)
	var writes atomic.Int32
	entered := make(chan struct{})
	release := make(chan struct{})
	srv := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "POST":
			if writes.Add(1) == 1 {
				close(entered)
			}
			<-release
		case strings.HasSuffix(r.URL.Path, id+"/json"):
			status := "running"
			if writes.Load() > 0 {
				status = "exited"
			}
			w.Write([]byte(`{"ID":"` + id + `","Name":"/web","State":{"Status":"` + status + `"}}`))
		case r.URL.Path == "/events":
			<-r.Context().Done()
		default:
			w.Write([]byte("[]"))
		}
	})}
	go srv.Serve(l)
	defer srv.Close()
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	o := dockerOffer{protected: true, socket: sock, header: metadata.Pairs(dockerCapability, "2", "nezha-docker-control", "1")}
	replies := make(chan *pb.DockerResponse, 4)
	begin := func() (*connectionSession, chan *pb.DockerCommand) {
		s := newConnectionSession(t.Context())
		tasks := o.bind(s, controlStream{ctx: s.requestTaskContext, replies: replies})
		return s, tasks.stream.(*dockerStream).state.ops
	}
	s, ops := begin()
	send := func(ops chan *pb.DockerCommand, request string) {
		ops <- &pb.DockerCommand{Request: strings.Repeat(request, 32), Action: "stop", Name: "web", Id: id, Expires: time.Now().Unix() + 10}
	}
	send(ops, "a")
	deadline := time.After(4 * time.Second)
	select {
	case <-entered:
	case <-deadline:
		t.Fatal("no mutation")
	}
	done := make(chan struct{})
	go reconnectAfterSessionExit(s, sessionShutdown{graceContext: t.Context(), cause: context.Canceled}, func() { close(done) })
	select {
	case <-done:
	case <-deadline:
		t.Fatal("reconnect waited for blocked mutation")
	}
	next, q := begin()
	defer next.stopAndWait(t.Context(), context.Canceled)
	for {
		send(q, "b")
		select {
		case reply := <-replies:
			if reply.Request != strings.Repeat("b", 32) {
				t.Fatal("old result leaked")
			}
			if reply.Code == "refused" && writes.Load() == 1 {
				return
			}
			if reply.Code != "conflict" {
				t.Fatal(reply.Code)
			}
			unblock()
			time.Sleep(time.Millisecond)
		case <-deadline:
			t.Fatal("did not finish recovery")
		}
	}
}
