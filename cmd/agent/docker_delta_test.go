package main

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nezhahq/agent/pkg/dockerdiscovery"
	pb "github.com/nezhahq/agent/proto"
)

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
		if reads != 1 || len(sent) != 1 || sent[0].Data != `{"e":1,"f":[]}` {
			t.Fatal("first sample")
		}
		step(5*time.Minute - time.Second)
		if reads != 1 || d.heartbeat(time.Now()) != "1:299:e" {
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
		var frame dockerFrame
		if json.Unmarshal([]byte(sent[2].Data), &frame) != nil || frame.Full == nil {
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
		if d.heartbeat(time.Now()) != "4:2:p" {
			t.Fatal(d.heartbeat(time.Now()))
		}
		mode <- true
		step(time.Second * 2)
		if len(sent) != 5 {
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
	if sample(a, b).Data != "{}" {
		t.Fatal("unchanged recovery")
	}
	a.ID = "c"
	var f dockerFrame
	if json.Unmarshal([]byte(sample(a, b).Data), &f) != nil || len(f.Upsert) != 1 || f.Upsert[0] != a || len(f.Remove) != 1 || f.Remove[0] != "a" {
		t.Fatal("rebuild")
	}
}
