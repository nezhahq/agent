package main

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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
