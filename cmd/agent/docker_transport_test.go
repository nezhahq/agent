package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/nezhahq/agent/model"
	pb "github.com/nezhahq/agent/proto"
	"google.golang.org/grpc/metadata"
)

type dockerStreamStub struct {
	pb.NezhaService_RequestTaskClient
	queue   []*pb.Task
	sent    string
	payload []byte
}

func (f *dockerStreamStub) Recv() (*pb.Task, error) {
	v := f.queue[0]
	f.queue = f.queue[1:]
	return v, nil
}
func (f *dockerStreamStub) Send(r *pb.TaskResult) error {
	f.sent = r.Data
	f.payload = r.Payload
	return nil
}

func TestDockerStreamPassThrough(t *testing.T) {
	f := &dockerStreamStub{queue: []*pb.Task{{Type: dockerReportV2}, {Type: dockerReportV2}, {Type: model.TaskTypeCommand}, {Type: dockerReportV2, Id: 45}, {Type: 999}}}
	d := &dockerSession{resync: make(chan struct{}, 1)}
	s := dockerStream{f, d}
	for _, typ := range []uint64{model.TaskTypeCommand, dockerReportV2, 999} {
		if got, err := s.Recv(); err != nil || got.Type != typ {
			t.Fatal(got, err)
		}
	}
	if len(d.resync) != 1 {
		t.Fatal("resync must coalesce")
	}
	d.pulse.Store(&dockerPulse{seq: 7, checked: time.Now()})
	for _, v := range []struct {
		typ         uint64
		in          string
		wantPayload bool
	}{{model.TaskTypeKeepalive, "native", false}, {model.TaskTypeCommand, "", false}, {model.TaskTypeKeepalive, "", true}} {
		if err := s.Send(&pb.TaskResult{Type: v.typ, Data: v.in}); err != nil || f.sent != v.in || (len(f.payload) > 0) != v.wantPayload {
			t.Fatal(f.sent, err)
		}
	}
}
func TestDockerStreamFallback(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "mock")
	for _, header := range []metadata.MD{
		nil, metadata.Pairs("nezha-docker-control", "1"),
		metadata.Pairs(dockerCapability, "2", dockerCapability, "2"),
		metadata.Pairs(dockerCapability, "3"),
	} {
		o := dockerOffer{socket: socket, header: header}
		f := new(dockerStreamStub)
		ctx := t.Context()
		if o.context(ctx) != ctx || o.bind(new(connectionSession), f).stream != f {
			t.Fatal("unknown peer wrapped")
		}
	}
}

func TestDockerAutomaticReadAndWriteSeparation(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip()
	}
	old := runtimeConfigSnapshot.Load()
	defer runtimeConfigSnapshot.Store(old)
	publishRuntimeConfig(model.AgentConfig{})
	t.Setenv("NDM_DOCKER_PROXY", "")
	t.Setenv("NDM_DOCKER_SOCKET", "/tmp/lab.sock")
	o := dockerOffer{protected: true, socket: "/tmp/lab.sock", header: metadata.Pairs("nezha-docker-control", "1", dockerCapability, "2")}
	check := func(want bool) {
		t.Helper()
		md, _ := metadata.FromOutgoingContext(o.context(t.Context()))
		if controlEnabled(o) != want || (len(md.Get("nezha-docker-control")) == 1) != want || !discoveryAccepted(md, o.socket) {
			t.Fatalf("invalid control negotiation %v", md)
		}
	}
	if controlEnabled(o) || discoverySocket() != "" {
		t.Fatal("proxy bypass")
	}
	os.Unsetenv("NDM_DOCKER_PROXY")
	o.protected = false
	check(false)
	o.protected = true
	check(true)
	os.Unsetenv("NDM_DOCKER_SOCKET")
	o.socket = "/var/run/docker.sock"
	check(true)
	t.Setenv("NDM_DOCKER_SOCKET", "")
	if controlEnabled(o) || discoverySocket() != "" {
		t.Fatal("disabled source")
	}
	o.socket = "/tmp/lab.sock"
	t.Setenv("NDM_DOCKER_SOCKET", o.socket)
	for _, v := range []string{"", "true", "0", " 1"} {
		o.header.Set("nezha-docker-control", v)
		check(false)
	}
	o.header.Set("nezha-docker-control", "1")
	check(true)
	o.header.Delete(dockerCapability)
	if controlEnabled(o) || discoveryAccepted(o.header, o.socket) {
		t.Fatal("missing Docker negotiation")
	}
	o.header.Set(dockerCapability, "2")
	o.header.Delete("nezha-docker-control")
	check(false)
	o.header.Set("nezha-docker-control", "1")
	t.Setenv("NDM_DOCKER_PROXY", o.socket)
	check(false)
	os.Unsetenv("NDM_DOCKER_PROXY")
	o.header.Set("nezha-docker-control", "1", "1")
	check(false)
	o.header.Set("nezha-docker-control", "1")
	check(true)
	publishRuntimeConfig(model.AgentConfig{DisableCommandExecute: true})
	check(false)
	if controlEnabled(o) || discoverySocket() != o.socket {
		t.Fatal("disabled commands must keep discovery")
	}
	t.Setenv("NDM_DOCKER_SOCKET", "tcp://localhost:2375")
	if discoveryAccepted(metadata.Pairs(dockerCapability, "2"), discoverySocket()) {
		t.Fatal("remote socket")
	}
}

func TestDockerProtectedControl(t *testing.T) {
	for _, tc := range []struct {
		server              string
		tls, insecure, want bool
	}{
		{"127.0.0.1:80", false, false, true}, {"[::1]:80", false, false, true}, {"panel:80", false, false, false}, {"panel:443", true, false, true}, {"panel:443", true, true, false},
	} {
		if protectedControl(connectionConfigTuple{Server: tc.server, TLS: tc.tls, InsecureTLS: tc.insecure}) != tc.want {
			t.Fatal(tc)
		}
	}
}
