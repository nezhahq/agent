package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestSelfUpdateLockRecoversAfterProcessDeath(t *testing.T) {
	const helperPath = "AGENT_TEST_LOCK_EXECUTABLE"
	if path := os.Getenv(helperPath); path != "" {
		release, err := acquireSelfUpdateLock(path)
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		fmt.Println("locked")
		_, _ = io.Copy(io.Discard, os.Stdin)
		return
	}

	path := filepath.Join(t.TempDir(), "nezha-agent")
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestSelfUpdateLockRecoversAfterProcessDeath$")
	child.Env = append(os.Environ(), helperPath+"="+path)
	child.Stderr = os.Stderr
	input, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	output, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if child.ProcessState == nil {
			_ = child.Process.Kill()
			_ = child.Wait()
		}
	}()
	var state string
	if _, err := fmt.Fscanln(output, &state); err != nil || state != "locked" {
		t.Fatalf("child lock: %q, %v", state, err)
	}
	if release, err := acquireSelfUpdateLock(path); err == nil {
		release()
		t.Fatal("second updater entered while owner was active")
	}
	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := child.Wait(); err == nil || ctx.Err() != nil {
		t.Fatalf("expected forced exit, wait=%v context=%v", err, ctx.Err())
	}
	for range 2 {
		release, err := acquireSelfUpdateLock(path)
		if err != nil {
			t.Fatalf("update blocked after lock owner exited: %v", err)
		}
		release()
	}
}

func TestSelfUpdateLockRejectsDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nezha-agent")
	if err := os.Mkdir(path+".update.lock", 0700); err != nil {
		t.Fatal(err)
	}
	if release, err := acquireSelfUpdateLock(path); err == nil {
		release()
		t.Error("accepted a directory as an update lock")
	}
}
