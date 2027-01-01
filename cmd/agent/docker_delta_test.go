package main

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nezhahq/agent/pkg/dockerdiscovery"
	pb "github.com/nezhahq/agent/proto"
	"google.golang.org/protobuf/proto"
)

func reportFrame(t *testing.T, r *pb.TaskResult) *pb.DockerReport {
	t.Helper()
	v := new(pb.DockerReport)
	if r == nil || !r.Successful || r.Data != "" || proto.Unmarshal(r.Payload, v) != nil || v.Sampled == 0 {
		t.Fatal("invalid report")
	}
	return v
}
func TestDockerTimers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		mode, dirty := make(chan bool, 1), make(chan struct{}, 100)
		mode <- true
		d := &dockerSession{resync: make(chan struct{}, 1)}
		var counter atomic.Int32
		reports := make(chan *pb.TaskResult, 32)
		go d.loop(ctx, mode, dirty, func() []dockerdiscovery.Container {
			if counter.Add(1) == 1 {
				return []dockerdiscovery.Container{}
			}
			return []dockerdiscovery.Container{{ID: "a", State: "running"}}
		}, func(r *pb.TaskResult) error {
			reports <- r
			return nil
		})
		var reads int32
		var sent []*pb.TaskResult
		step := func(dt time.Duration) {
			time.Sleep(dt)
			synctest.Wait()
			reads = counter.Load()
			for len(reports) > 0 {
				sent = append(sent, <-reports)
			}
		}
		step(0)
		if reads != 1 || len(sent) != 1 || !reportFrame(t, sent[0]).Full || reportFrame(t, sent[0]).Epoch != 1 {
			t.Fatal("first sample")
		}
		step(5*time.Minute - time.Second)
		var beat pb.DockerHeartbeat
		if reads != 1 || proto.Unmarshal(d.heartbeat(time.Now()), &beat) != nil || beat.Sequence != 1 || beat.Age != 299 || beat.Polling {
			t.Fatal("idle")
		}
		step(time.Second)
		if reads != 2 || len(sent) != 2 {
			t.Fatal("missed event not reconciled")
		}
		step(time.Hour - 5*time.Minute)
		if reads != 13 || len(sent) != 3 || sent[2].Id != 3 {
			t.Fatalf("hourly calibration: %d %d", reads, len(sent))
		}
		if !reportFrame(t, sent[2]).Full {
			t.Fatal("expected full")
		}
		for range 100 {
			dirty <- struct{}{}
		}
		synctest.Wait()
		step(time.Second)
		if reads != 14 || len(sent) != 3 {
			t.Fatalf("burst %d", reads)
		}
		d.resync <- struct{}{}
		step(time.Second * 2)
		if len(sent) != 4 {
			t.Fatal("resync")
		}
		mode <- false
		step(time.Second * 2)
		if proto.Unmarshal(d.heartbeat(time.Now()), &beat) != nil || beat.Sequence != 5 || beat.Age != 2 || !beat.Polling {
			t.Fatal(d.heartbeat(time.Now()))
		}
		mode <- true
		step(time.Second * 2)
		if len(sent) != 6 || reportFrame(t, sent[4]).Epoch != 0 || reportFrame(t, sent[5]).Epoch == 0 {
			t.Fatal("stream reconnect needs full")
		}
	})
}

func TestDockerDeltas(t *testing.T) {
	var s dockerSender
	now := time.Now()
	a := dockerdiscovery.Container{ID: "a", Name: "web"}
	b := dockerdiscovery.Container{ID: "b", Name: "worker"}
	sample := func(rows ...dockerdiscovery.Container) *pb.TaskResult { return s.sample(rows, now, false) }
	sample(a, b)
	if sample(b, a) != nil {
		t.Fatal("reorder")
	}
	if sample().Successful || sample() != nil {
		t.Fatal("error transition")
	}
	if !reportFrame(t, sample(a, b)).Full {
		t.Fatal("unchanged recovery")
	}
	a.ID = "c"
	f := reportFrame(t, sample(a, b))
	if len(f.Rows) != 1 || f.Rows[0].Id != a.ID || len(f.Removed) != 1 || f.Removed[0] != "a" {
		t.Fatal("rebuild")
	}
}

func TestDockerFailureResyncAndObservedLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		d := &dockerSession{resumed: true, resync: make(chan struct{}, 1)}
		reads := 0
		output := make(chan *pb.TaskResult, 8)
		go d.loop(ctx, nil, nil, func() []dockerdiscovery.Container {
			reads++
			if reads <= 2 {
				d.failure = "engine"
				return nil
			}
			d.failure = ""
			if reads <= 4 {
				return []dockerdiscovery.Container{{Image: strings.Repeat("x", 550920)}}
			}
			return []dockerdiscovery.Container{}
		}, func(r *pb.TaskResult) error { output <- r; return nil })
		check := func(reason string) {
			t.Helper()
			r := <-output
			var v pb.DockerReport
			if r.Successful || proto.Unmarshal(r.Payload, &v) != nil || v.Failure != reason {
				t.Fatal("wrong failure", v.Failure)
			}
		}
		check("engine")
		d.resync <- struct{}{}
		check("engine")
		check("limit")
		r := <-output
		if r.Id != 4 || !reportFrame(t, r).Full {
			t.Fatal("repeated limit or missing full")
		}
	})
}
func TestDisconnectDuringListInvalidatesFirstFrame(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		gen := uint64(0)
		d := dockerSession{resumed: true, evidence: func() (uint64, bool) { return gen, gen == 0 }}
		dirty := make(chan struct{}, 1)
		out := make(chan *pb.TaskResult, 2)
		listed := false
		go d.loop(ctx, nil, dirty, func() []dockerdiscovery.Container {
			if listed {
				gen++
			}
			listed = true
			return []dockerdiscovery.Container{}
		}, func(r *pb.TaskResult) error { out <- r; return nil })
		if reportFrame(t, <-out).Epoch == 0 {
			t.Fatal("missing epoch")
		}
		dirty <- struct{}{}
		v := reportFrame(t, <-out)
		if !v.Full || v.Epoch != 0 {
			t.Fatal("lost event history not invalidated")
		}
	})
}

func TestDockerDefaultDiscoveryVersusLoss(t *testing.T) {
	var seen bool
	w := dockerWatch{defaultSeen: &seen}
	_, err := dockerdiscovery.List(t.Context(), "/tmp/ndm-absent-default-test/docker.sock")
	if !dockerdiscovery.EngineDown(err, false) {
		t.Skip("Unix sockets unavailable")
	}
	if w.failureReason(err, false, false) != "" || w.failureReason(err, false, true) != "engine" || w.failureReason(err, true, true) != "" {
		t.Fatal("initial discovery or proxy")
	}
	w.failureReason(nil, false, false)
	if w.failureReason(err, false, false) != "engine" {
		t.Fatal("lost previously working default socket")
	}
}
