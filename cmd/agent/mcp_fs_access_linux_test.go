package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestMCPRejectsMagicDirectoryAliases(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")
	if err := os.Mkdir(data, 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(data, "settings")
	if err := os.WriteFile(file, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	dir, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	alias := filepath.Join(root, "directory-link")
	if err := os.Symlink(fmt.Sprintf("/proc/self/fd/%d", dir.Fd()), alias); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(alias, "data", "settings")
	if f, err := openMCPPathByComponent(path, unix.O_RDONLY|unix.O_NOFOLLOW); err == nil {
		f.Close()
		t.Error("fallback accepted a magic link")
	}
	if f, err := openRegularNoFollow(path); err == nil {
		f.Close()
		t.Error("read accepted a magic directory alias")
	}
	if f, err := openDirNoFollow(filepath.Dir(path)); err == nil {
		f.Close()
		t.Error("list accepted a magic directory alias")
	}
	if err := writeMCPFile(t.Context(), path, "", "", false, func(w io.Writer) error { _, err := io.WriteString(w, "new"); return err }); err == nil {
		t.Error("write accepted a magic directory alias")
	}
	if _, err := deleteMCPFile(context.Background(), path, true); err == nil {
		t.Error("delete accepted a magic directory alias")
	}
	if b, err := os.ReadFile(file); err != nil || string(b) != "original" {
		t.Fatalf("unexpected target state: %q %v", b, err)
	}
	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(root, alias); err != nil {
		t.Fatal(err)
	}
	fallback, err := openMCPPathByComponent(path, unix.O_RDONLY|unix.O_NOFOLLOW)
	if err != nil {
		t.Fatal(err)
	}
	defer fallback.Close()
	if b, err := io.ReadAll(fallback); err != nil || string(b) != "original" {
		t.Fatalf("ordinary fallback alias: %q %v", b, err)
	}
	f, err := openRegularNoFollow(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if b, err := io.ReadAll(f); err != nil || string(b) != "original" {
		t.Fatalf("ordinary alias: %q %v", b, err)
	}
}
