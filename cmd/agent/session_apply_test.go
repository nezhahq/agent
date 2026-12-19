package main

import (
	"context"
	"testing"
	"time"

	"github.com/nezhahq/agent/model"
	pb "github.com/nezhahq/agent/proto"
)

func TestReceiveTransferCancellationWhileResultsBlocked(t *testing.T) {
	restoreRuntimeConfigSnapshot(t)
	clearReloadTimer()
	defer clearReloadTimer()
	publishRuntimeConfig(model.AgentConfig{Server: "dashboard.test:443", ClientSecret: "original", UUID: "00000000-0000-0000-0000-000000000001", TLS: true})
	s := newConnectionSession(t.Context())
	defer func() {
		s.signalExit(context.Canceled)
		s.cancelStream(context.Canceled)
		s.waitForDaemons()
	}()
	stream := newRequestTaskStreamFixture(s.requestTaskContext, streamCallAllowance{recv: 36, send: 35})
	request := s.bindRequestTask(stream)
	s.startDaemon(func() { receiveTasksDaemon(request, s) })
	stream.releaseRecv(&pb.Task{Id: 1, Type: model.TaskTypeServerTransferApply, Data: `{"client_secret":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`}, nil)
	stream.waitWriteEntered(t, streamWriteSend)
	// Leave the first Send blocked, exhaust the 32 ordinary slots, then
	// put one more task ahead of the real cancellation on the same stream.
	for id := uint64(2); id <= 34; id++ {
		stream.releaseRecv(&pb.Task{Id: id, Type: model.TaskTypeKeepalive}, nil)
	}
	stream.releaseRecv(&pb.Task{Id: 35, Type: model.TaskTypeServerTransferApply, Data: `{"client_secret":"original"}`}, nil)
	// Recv #36 proves dispatch of the cancellation completed, without
	// waiting for goroutines blocked on the request stream's send mutex.
	deadline := time.After(3 * time.Second)
	for i := range 36 {
		select {
		case <-stream.recvEntered:
		case <-deadline:
			t.Fatalf("receiver stalled before Recv #%d, active=%d", i+1, len(s.resultSlots))
		}
	}
	reloadMu.Lock()
	canceled := pendingEdit != nil && pendingEdit.ClientSecret == "original"
	reloadMu.Unlock()
	if !canceled || len(s.resultSlots) != 32 || s.exitContext.Err() != nil {
		t.Fatalf("before transfer deadline: canceled=%t active=%d exit=%v", canceled, len(s.resultSlots), s.exitContext.Err())
	}
	for i := range 35 {
		if i > 0 {
			stream.waitWriteEntered(t, streamWriteSend)
		}
		stream.releaseWrite(streamWriteSend, nil)
	}
	// Send entry precedes the fixture recording the payload. Wait for
	// the final Send to leave the serializer before reading the replies.
	request.sendMu.Lock()
	request.sendMu.Unlock()
	seen := make(map[uint64]bool)
	for _, reply := range stream.sentMessages() {
		if seen[reply.Id] || reply.Id < 1 || reply.Id > 35 {
			t.Fatalf("unexpected reply %v", reply)
		}
		seen[reply.Id] = true
		if (reply.Id == 1 || reply.Id == 35) && !reply.Successful {
			t.Fatalf("transfer task %d rejected", reply.Id)
		}
	}
	if len(seen) != 35 {
		t.Fatalf("delivered=%d", len(seen))
	}
}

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
