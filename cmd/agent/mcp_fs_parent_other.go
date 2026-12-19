//go:build !linux

package main

import (
	"os"

	"github.com/nezhahq/agent/pkg/hostfs"
)

func openMCPPath(path string, flags int) (*os.File, error) { return os.OpenFile(path, flags, 0) }
func mcpPathInfo(path string) (os.FileInfo, error)         { return os.Lstat(path) }
func mcpListingRoot(dir *os.File) (*os.Root, error) {
	root, err := os.OpenRoot(dir.Name())
	if err != nil {
		return nil, err
	}
	first, err := dir.Stat()
	if err != nil {
		root.Close()
		return nil, err
	}
	second, err := root.Stat(".")
	if err != nil || !os.SameFile(first, second) {
		root.Close()
		return nil, hostfs.ErrHandleMismatch
	}
	return root, nil
}

// Linux procfs magic links have no counterpart on the other release targets.
func verifyMCPParent(*hostfs.Anchor) error { return nil }
