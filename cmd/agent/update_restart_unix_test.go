//go:build unix

package main

import (
	"context"
	"errors"
	"os"
	"reflect"
	"testing"
)

func resetAgentProcessesForTest(t *testing.T) {
	t.Helper()
	agentProcesses.mu.Lock()
	origClosing := agentProcesses.closing
	origCtx := agentProcesses.ctx
	origCancel := agentProcesses.cancel
	agentProcesses.closing = false
	agentProcesses.ctx = nil
	agentProcesses.cancel = nil
	agentProcesses.mu.Unlock()
	t.Cleanup(func() {
		agentProcesses.mu.Lock()
		agentProcesses.closing = origClosing
		agentProcesses.ctx = origCtx
		agentProcesses.cancel = origCancel
		agentProcesses.mu.Unlock()
	})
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
	finish()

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
