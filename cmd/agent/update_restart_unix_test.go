//go:build unix

package main

import (
	"context"
	"errors"
	"os"
	"reflect"
	"testing"
	"testing/synctest"

	"github.com/nezhahq/agent/model"
	"github.com/nezhahq/agent/pkg/pty"
	pb "github.com/nezhahq/agent/proto"
)

func resetAgentProcessesForTest(t *testing.T) {
	t.Helper()
	previous := agentProcesses
	agentProcesses = new(taskProcessLifetime)
	t.Cleanup(func() { agentProcesses = previous })
}

func TestExitAfterUpdate_ExecsNewBinaryAfterStoppingSessionAndTasks(t *testing.T) {
	origClose := closeActiveSessionForUpdate
	origResolve := resolveUpdatedExecutable
	origExec := execUpdatedBinary
	origExit := exitUpdatedProcess
	origArgs := os.Args
	resetAgentProcessesForTest(t)
	t.Cleanup(func() {
		closeActiveSessionForUpdate = origClose
		resolveUpdatedExecutable = origResolve
		execUpdatedBinary = origExec
		exitUpdatedProcess = origExit
		os.Args = origArgs
	})

	taskCtx, finish, ok := agentProcesses.begin(context.Background())
	if !ok {
		t.Fatal("failed to register task process")
	}
	go func() {
		<-taskCtx.Done()
		finish()
	}()

	var events []string
	var gotPath string
	var gotArgs []string
	var gotEnv []string
	exitCalled := false

	os.Args = []string{"nezha-agent", "-c", "/etc/nezha/config.yml"}
	closeActiveSessionForUpdate = func() {
		events = append(events, "close-session")
	}
	resolveUpdatedExecutable = func() (string, error) {
		events = append(events, "resolve")
		return "/opt/nezha/agent/nezha-agent", nil
	}
	execUpdatedBinary = func(argv0 string, argv []string, envv []string) error {
		events = append(events, "exec")
		gotPath = argv0
		gotArgs = argv
		gotEnv = envv
		return nil
	}
	exitUpdatedProcess = func(int) {
		exitCalled = true
	}

	exitAfterUpdate()

	if exitCalled {
		t.Fatal("expected unix exec path not to call exitUpdatedProcess on success")
	}
	if !reflect.DeepEqual(events, []string{"close-session", "resolve", "exec"}) {
		t.Fatalf("unexpected call order: %v", events)
	}
	if gotPath != "/opt/nezha/agent/nezha-agent" {
		t.Fatalf("got exec path %q, want /opt/nezha/agent/nezha-agent", gotPath)
	}
	if !reflect.DeepEqual(gotArgs, os.Args) {
		t.Fatalf("got exec args %v, want %v", gotArgs, os.Args)
	}
	if len(gotEnv) != len(os.Environ()) {
		t.Fatalf("got env length %d, want %d", len(gotEnv), len(os.Environ()))
	}
	if taskCtx.Err() == nil {
		t.Fatal("expected task context to be canceled by agentProcesses.stop()")
	}
}

func TestExitAfterUpdate_FallsBackToExitOnExecError(t *testing.T) {
	origClose := closeActiveSessionForUpdate
	origResolve := resolveUpdatedExecutable
	origExec := execUpdatedBinary
	origExit := exitUpdatedProcess
	resetAgentProcessesForTest(t)
	t.Cleanup(func() {
		closeActiveSessionForUpdate = origClose
		resolveUpdatedExecutable = origResolve
		execUpdatedBinary = origExec
		exitUpdatedProcess = origExit
	})

	closeActiveSessionForUpdate = func() {}
	resolveUpdatedExecutable = func() (string, error) { return "/opt/nezha/agent/nezha-agent", nil }
	execUpdatedBinary = func(string, []string, []string) error { return errors.New("exec denied") }
	gotCode := 0
	exitUpdatedProcess = func(code int) { gotCode = code }

	exitAfterUpdate()

	if gotCode != 1 {
		t.Fatalf("got exit code %d, want 1", gotCode)
	}
}

func TestExitAfterUpdate_FallsBackToExitOnResolveError(t *testing.T) {
	origClose := closeActiveSessionForUpdate
	origResolve := resolveUpdatedExecutable
	origExec := execUpdatedBinary
	origExit := exitUpdatedProcess
	resetAgentProcessesForTest(t)
	t.Cleanup(func() {
		closeActiveSessionForUpdate = origClose
		resolveUpdatedExecutable = origResolve
		execUpdatedBinary = origExec
		exitUpdatedProcess = origExit
	})

	closeActiveSessionForUpdate = func() {}
	resolveUpdatedExecutable = func() (string, error) { return "", errors.New("stat failed") }
	execCalled := false
	execUpdatedBinary = func(string, []string, []string) error {
		execCalled = true
		return nil
	}
	gotCode := 0
	exitUpdatedProcess = func(code int) { gotCode = code }

	exitAfterUpdate()

	if execCalled {
		t.Fatal("execUpdatedBinary must not be called when resolving executable fails")
	}
	if gotCode != 1 {
		t.Fatalf("got exit code %d, want 1", gotCode)
	}
}

type restartingTerminal struct {
	*terminalTestPTY
	release chan struct{}
}

func (p *restartingTerminal) Close() error {
	<-p.release
	return p.terminalTestPTY.Close()
}

func TestUpdateWaitsForTerminalCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		resetAgentProcessesForTest(t)
		session := newConnectionSession(context.Background())
		previous := activeSession.Swap(session)
		defer activeSession.Store(previous)
		tty := &restartingTerminal{newTerminalTestPTY(), make(chan struct{})}
		stream := &terminalTestStream{}
		stream.recvHook = func() (*pb.IOStreamData, error) {
			<-stream.ctx.Done()
			return nil, context.Cause(stream.ctx)
		}
		handler := newTerminalHandler()
		handler.openStream = func(ctx context.Context) (pb.NezhaService_IOStreamClient, error) {
			stream.ctx = ctx
			return stream, nil
		}
		handler.startPTY = func() (pty.IPty, error) { return tty, nil }
		session.startLongLivedStreamTask(func(ctx context.Context) {
			handler.run(ctx, taskFeatureGates{}, &pb.Task{Type: model.TaskTypeTerminalGRPC, Data: `{"StreamID":"monitor-terminal"}`})
		})
		awaitStreamSignal(t, tty.readEntered, "terminal ready")

		originalExec, originalExit := execUpdatedBinary, exitUpdatedProcess
		defer func() { execUpdatedBinary, exitUpdatedProcess = originalExec, originalExit }()
		execs := 0
		execUpdatedBinary = func(string, []string, []string) error {
			execs++
			if tty.closes() != 1 {
				t.Error("exec before terminal cleanup")
			}
			return nil
		}
		exitUpdatedProcess = func(int) { t.Error("unexpected restart fallback") }
		// Dashboard upgrades are themselves registered stream tasks.
		session.startLongLivedStreamTask(func(context.Context) { exitAfterUpdate() })
		synctest.Wait()
		if session.longLivedTaskContext.Err() == nil || execs != 0 {
			t.Error("restart must cancel the session and wait for PTY close")
		}
		close(tty.release)
		synctest.Wait()
		if execs != 1 || tty.closes() != 1 || session.longLivedStreamTasks.activeCount() != 0 {
			t.Error("restart did not complete exactly once after terminal cleanup")
		}
	})
}

func TestUpdateFallsBackWhenProcessCleanupTimesOut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		resetAgentProcessesForTest(t)
		ctx, finish, ok := agentProcesses.begin(context.Background())
		if !ok {
			t.Fatal("process registration failed")
		}
		defer finish()
		originalExec, originalExit := execUpdatedBinary, exitUpdatedProcess
		defer func() { execUpdatedBinary, exitUpdatedProcess = originalExec, originalExit }()
		execUpdatedBinary = func(string, []string, []string) error {
			t.Error("exec while a process is still running")
			return nil
		}
		var exits []int
		exitUpdatedProcess = func(code int) { exits = append(exits, code) }
		exitAfterUpdate()
		if ctx.Err() == nil || !reflect.DeepEqual(exits, []int{1}) {
			t.Errorf("shutdown timeout: err=%v exits=%v", ctx.Err(), exits)
		}
	})
}
