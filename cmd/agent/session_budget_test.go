package main

import (
	"context"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nezhahq/agent/model"
	pb "github.com/nezhahq/agent/proto"
)

func TestSessionRejectsTasksAfterExit(t *testing.T) {
	session := newConnectionSession(context.Background())
	session.signalExit(io.EOF)
	called := false
	execution := agentTaskExecution{session: session, parent: session.requestTaskContext, runTask: func(context.Context, *model.AgentConfig, *pb.Task) *pb.TaskResult { called = true; return nil }}
	execution.dispatch(&pb.Task{Type: model.TaskTypeApplyConfig})
	if called {
		t.Fatal("accepted configuration from exiting session")
	}
}

func TestStreamBudgetsAreIndependentAndReleased(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newConnectionSession(t.Context())
		started := make(chan uint64, 80)
		e := agentTaskExecution{session: s, parent: s.exitContext, runTask: func(ctx context.Context, _ *model.AgentConfig, task *pb.Task) *pb.TaskResult {
			started <- task.Id
			<-ctx.Done()
			return nil
		}}
		for id := uint64(1); id <= 49; id++ {
			e.dispatch(&pb.Task{Id: id, Type: model.TaskTypeNAT})
		}
		for id := uint64(50); id <= 58; id++ {
			e.dispatch(&pb.Task{Id: id, Type: model.TaskTypeFsTransfer})
		}
		e.dispatch(&pb.Task{Id: 59, Type: model.TaskTypeTerminalGRPC})
		synctest.Wait()
		if len(started) != 57 || s.longLivedStreamTasks.activeCount() != 57 {
			t.Errorf("started %d, registered %d", len(started), s.longLivedStreamTasks.activeCount())
		}
		for len(started) > 0 {
			if id := <-started; id == 49 || id == 58 {
				t.Errorf("over-budget stream %d started", id)
			}
		}
		s.stopAndWait(t.Context(), context.Canceled)
		if len(s.natSlots)+len(s.transferSlots)+len(s.interactiveSlots) != 0 || s.longLivedStreamTasks.activeCount() != 0 {
			t.Error("stream slot leaked")
		}
	})
}

func TestResultBackpressureStopsOnSessionExit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newConnectionSession(t.Context())
		started := make(chan struct{}, 33)
		e := agentTaskExecution{session: s, parent: s.exitContext, runTask: func(ctx context.Context, _ *model.AgentConfig, _ *pb.Task) *pb.TaskResult {
			started <- struct{}{}
			<-ctx.Done()
			return nil
		}}
		finished := make(chan struct{})
		go func() {
			defer close(finished)
			for range 33 {
				e.dispatch(&pb.Task{Type: model.TaskTypeKeepalive})
			}
		}()
		synctest.Wait()
		if len(started) != 32 {
			t.Errorf("active tasks %d, want 32", len(started))
		}
		select {
		case <-finished:
			t.Error("receiver bypassed backpressure")
		default:
		}
		s.signalExit(context.Canceled)
		<-finished
		synctest.Wait()
		if len(s.resultSlots) != 0 || len(started) != 32 {
			t.Errorf("after exit: occupied %d, started %d", len(s.resultSlots), len(started))
		}
	})
}

func TestNATDialIsBounded(t *testing.T) {
	stream := &natTestStream{}
	hasDeadline := make(chan bool, 1)
	done := runNATHandlerForTest(t, natTestRun{parent: context.Background(), stream: stream, dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		deadline, ok := ctx.Deadline()
		hasDeadline <- ok && time.Until(deadline) > 0 && time.Until(deadline) <= 15*time.Second
		return nil, context.DeadlineExceeded
	}, keepaliveInterval: time.Hour})
	awaitStreamSignal(t, done, "dial failure cleanup")
	if !<-hasDeadline {
		t.Error("NAT dial did not have its own deadline")
	}
}
