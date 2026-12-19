package main

import (
	"runtime"

	"github.com/nezhahq/agent/pkg/hostfs"
)

// Never reopen the directory by path after rename. Windows retains the existing
// file-only flush contract; POSIX also requires syncing the directory entry.
func fsyncDir(anchor *hostfs.Anchor) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	return anchor.SyncDirectory()
}
