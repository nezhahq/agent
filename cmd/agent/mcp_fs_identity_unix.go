//go:build !windows

package main

import (
	"fmt"
	"github.com/nezhahq/agent/pkg/hostfs"
	"os"
	"syscall"
)

// Directory aliases must serialize against the same name in the same directory.
func mcpEntryLockKey(anchor *hostfs.Anchor) (string, error) {
	info, err := anchor.NativeDirectory().Stat()
	if err != nil {
		return "", err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", os.ErrInvalid
	}
	return fmt.Sprintf("%d:%d/%s", stat.Dev, stat.Ino, anchor.FinalName()), nil
}

func checkReplacementOwner(anchor *hostfs.Anchor, target os.FileInfo) error {
	parent, err := anchor.NativeDirectory().Stat()
	if err != nil {
		return err
	}
	if parent.Mode()&os.ModeSticky == 0 || parent.Mode().Perm()&0002 == 0 {
		return nil
	}
	dir, ok := parent.Sys().(*syscall.Stat_t)
	if !ok {
		return os.ErrInvalid
	}
	old, ok := target.Sys().(*syscall.Stat_t)
	if !ok {
		return os.ErrInvalid
	}
	// Never hand uploaded bytes to a stranger who reserved the name in a shared directory.
	if int(old.Uid) != os.Geteuid() && old.Uid != dir.Uid {
		return os.ErrPermission
	}
	return nil
}
