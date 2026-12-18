package main

import (
	"bytes"
	"context"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"testing"
)

func TestReplacementPreservesACLAndUserAttributes(t *testing.T) {
	path := createPrivateFile(t)
	// Linux POSIX ACL version 2: owner rw, named UID read, group none, mask read, others none.
	acl := []byte{2, 0, 0, 0, 1, 0, 6, 0, 255, 255, 255, 255, 2, 0, 4, 0, 42, 0, 0, 0, 4, 0, 0, 0, 255, 255, 255, 255, 16, 0, 4, 0, 255, 255, 255, 255, 32, 0, 0, 0, 255, 255, 255, 255}
	attrs := map[string][]byte{"user.agent-note": []byte("protected"), "system.posix_acl_access": acl}
	for key, v := range attrs {
		if err := unix.Setxattr(path, key, v, 0); err != nil {
			t.Fatal(err)
		}
	}
	if err := writeMCPFile(context.Background(), path, "", "", false, func(w io.Writer) error { _, err := io.WriteString(w, "new"); return err }); err != nil {
		t.Fatal(err)
	}
	for key, v := range attrs {
		buf := make([]byte, 256)
		n, err := unix.Getxattr(path, key, buf)
		if err != nil || !bytes.Equal(buf[:n], v) {
			t.Errorf("%s not preserved: %v", key, err)
		}
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "new" {
		t.Fatal("missing replacement data")
	}
}
