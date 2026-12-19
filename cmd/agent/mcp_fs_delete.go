package main

import (
	"context"
	"errors"
	"github.com/nezhahq/agent/pkg/hostfs"
	"io"
	"os"
)

func deleteMCPFile(ctx context.Context, path string, recursive bool) (int, error) {
	anchor, err := hostfs.New(path)
	if err != nil {
		return 0, err
	}
	defer anchor.Close()
	if len(anchor.MissingParents()) != 0 {
		if recursive {
			return 0, nil
		}
		return 0, os.ErrNotExist
	}
	if err := verifyMCPParent(anchor); err != nil {
		return 0, err
	}
	key, err := mcpEntryLockKey(anchor)
	if err != nil {
		return 0, err
	}
	unlock, err := fsPathMu.lockForMutation(ctx, key)
	if err != nil {
		return 0, err
	}
	defer unlock()
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if !recursive {
		if err := anchor.Root().Remove(anchor.FinalName()); err != nil {
			return 0, err
		}
		return 1, nil
	}
	return removeMCPEntry(ctx, anchor.Root(), anchor.FinalName(), 0)
}

// Count only actual removals. Never walk by absolute name after anchoring, or
// follow a symlink where the caller asked to remove the link itself.
func removeMCPEntry(ctx context.Context, parent *os.Root, name string, depth int) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	info, err := parent.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	count := 0
	if info.IsDir() {
		// Each active level owns a directory and a batch reader. Keep a fixed
		// descriptor budget rather than relying on unbounded RemoveAll recursion.
		if depth >= 64 {
			return 0, errors.New("directory nesting exceeds delete budget")
		}
		dir, err := parent.OpenRoot(name)
		if err != nil {
			return 0, err
		}
		defer dir.Close()
		reader, err := dir.Open(".")
		if err != nil {
			return 0, err
		}
		defer reader.Close()
		actual, err := reader.Stat()
		if err != nil {
			return 0, err
		}
		if !os.SameFile(info, actual) {
			return 0, hostfs.ErrFinalTargetChanged
		}
		for {
			names, readErr := reader.Readdirnames(128)
			for _, child := range names {
				n, err := removeMCPEntry(ctx, dir, child, depth+1)
				if err != nil {
					return count, err
				}
				count += n
			}
			if readErr == io.EOF {
				break
			}
			if readErr != nil {
				return count, readErr
			}
		}
		if !sameWriteEntry(parent, name, info) {
			return count, hostfs.ErrFinalTargetChanged
		}
	}
	if err := ctx.Err(); err != nil {
		return count, err
	}
	if err := parent.Remove(name); err != nil {
		return count, err
	}
	return count + 1, nil
}
