package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nezhahq/agent/pkg/dockerdiscovery"
	pb "github.com/nezhahq/agent/proto"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestDockerTransportLease(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("unix socket")
	}
	socket := filepath.Join(t.TempDir(), "s")
	t.Setenv("NDM_DOCKER_PROXY", socket)
	l, e := net.Listen("unix", socket)
	if e != nil {
		t.Fatal(e)
	}
	h := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})}
	go h.Serve(l)
	defer h.Close()
	var c dockerContinuity
	defer c.close()
	first := func() *dockerWatch {
		w := c.acquire(socket, &dockerSession{})
		select {
		case up := <-w.mode:
			if !up {
				t.Fatal("no stream")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timeout")
		}
		return w
	}
	w := first()
	c.disconnect(io.EOF)
	d := &dockerSession{}
	if c.acquire(socket, d) != w || !d.resumed {
		t.Fatal("lost warm subscription")
	}
	c.disconnect(status.Error(codes.PermissionDenied, "denied"))
	if c.watch != nil {
		t.Fatal("revoked")
	}
	w = first()
	c.disconnect(io.EOF)
	if err := os.Rename(socket, socket+".old"); err != nil {
		t.Fatal(err)
	}
	if c.acquire(socket, &dockerSession{}) == w {
		t.Fatal("changed socket")
	}
}

func TestDockerStartEdits(t *testing.T) {
	var s dockerSender
	row := dockerdiscovery.Container{ID: "a", Image: "demo", State: "running"}
	sample := func() *pb.TaskResult { return s.sample([]dockerdiscovery.Container{row}, time.Now(), false) }
	sample()
	for _, stamp := range []int64{55, 0} {
		row.Started = stamp
		f := reportFrame(t, sample())
		if sample() != nil {
			t.Fatal("duplicate")
		}

		e := f.Edits[0]
		if e.Started == nil || *e.Started != stamp || f.Rows != nil {
			t.Fatal("edit")
		}
	}
}

func TestDockerRefillDoesNotRenewInventory(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		mode := make(chan bool, 1)
		mode <- true
		var reads, fills atomic.Int32
		d := &dockerSession{startRetry: time.Second, refill: func(*dockerSender) (dockerFrame, bool) { fills.Add(1); return dockerFrame{}, true }}
		go d.loop(ctx, mode, nil, func() []dockerdiscovery.Container { reads.Add(1); return []dockerdiscovery.Container{} }, func(*pb.TaskResult) error { return nil })
		time.Sleep(299 * time.Second)
		synctest.Wait()
		var beat pb.DockerHeartbeat
		if reads.Load() != 1 || fills.Load() != 299 || proto.Unmarshal(d.heartbeat(time.Now()), &beat) != nil || beat.Sequence != 1 || beat.Age != 299 || beat.Polling {
			t.Fatal(reads.Load(), fills.Load())
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if reads.Load() != 2 {
			t.Fatal("lost periodic check")
		}
	})
}
