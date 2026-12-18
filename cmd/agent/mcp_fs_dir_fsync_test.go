package main

import (
	"path/filepath"
	"runtime"
	"testing"

	"github.com/nezhahq/agent/pkg/hostfs"
)

// M5 regression: after a successful rename, the agent must fsync the
// parent directory so a crash cannot lose the directory entry. The
// success reply happens before the entry is durable, which makes the
// API stronger than what the kernel actually guarantees on POSIX.
func TestFsyncDir_SucceedsOnExistingDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX-only durability primitive; Windows fsyncs metadata via the file handle")
	}
	anchor, err := hostfs.New(filepath.Join(t.TempDir(), "target"))
	if err != nil {
		t.Fatal(err)
	}
	defer anchor.Close()
	if err := fsyncDir(anchor); err != nil {
		t.Fatalf("fsyncDir on a real directory must succeed, got %v", err)
	}
}

func TestFsyncDir_ReturnsErrorOnClosedDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX-only durability primitive")
	}
	anchor, err := hostfs.New(filepath.Join(t.TempDir(), "target"))
	if err != nil {
		t.Fatal(err)
	}
	if err := anchor.Close(); err != nil {
		t.Fatal(err)
	}
	if err := fsyncDir(anchor); err == nil {
		t.Fatal("fsyncDir must surface a directory sync failure")
	}
}
