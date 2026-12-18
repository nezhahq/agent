package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestExecDirectoryUsesPinnedHandle(t *testing.T) {
	path := t.TempDir()
	target := filepath.Join(path, "cwd")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("pwd")
	release, err := prepareExecDirectory(context.Background(), cmd, target)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	moved := filepath.Join(path, "moved")
	if err := os.Rename(target, moved); err != nil {
		t.Fatal(err)
	}
	got, err := cmd.Output()
	if err != nil || string(got) != moved+"\n" {
		t.Fatalf("cwd=%q err=%v", got, err)
	}
}
func TestTaskProcessLifetimeStopsAndRejectsNewWork(t *testing.T) {
	var owner taskProcessLifetime
	ctx, done, ok := owner.begin(context.Background())
	if !ok {
		t.Fatal("rejected first task")
	}
	go func() { <-ctx.Done(); done() }()
	owner.stop()
	if ctx.Err() == nil {
		t.Fatal("task not cancelled")
	}
	if _, _, ok := owner.begin(context.Background()); ok {
		t.Fatal("accepted task during shutdown")
	}
}
