package main

import (
	"context"
	"github.com/nezhahq/agent/model"
	pb "github.com/nezhahq/agent/proto"
	"testing"
	"time"
)

func TestApplyResultBackpressureDoesNotBlockTransferCancellation(t *testing.T) {
	session := newConnectionSession(context.Background())
	defer session.signalExit(context.Canceled)
	release := make(chan struct{})
	defer close(release)
	entered := make(chan struct{}, 2)
	applied := make(chan uint64, 2)
	e := agentTaskExecution{session: session, parent: session.exitContext, runTask: func(_ context.Context, _ *model.AgentConfig, task *pb.Task) *pb.TaskResult {
		applied <- task.Id
		return &pb.TaskResult{Id: task.Id, Type: task.Type}
	}, send: func(*pb.TaskResult) error { entered <- struct{}{}; <-release; return nil }}
	go func() {
		for _, id := range []uint64{1, 2} {
			e.dispatch(&pb.Task{Id: id, Type: model.TaskTypeServerTransferApply})
		}
	}()
	for _, want := range []uint64{1, 2} {
		select {
		case got := <-applied:
			if got != want {
				t.Fatalf("apply order: %d want %d", got, want)
			}
		case <-time.After(time.Second):
			t.Fatal("configuration receive loop blocked by Send")
		}
	}
}
