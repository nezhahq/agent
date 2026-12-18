package main

import (
	"context"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"strconv"
)

// Linux may suspend the parent thread during fork/exec. Resolve a potentially
// slow working directory before Start, then chdir via the pinned descriptor.
// O_PATH needs search permission, not permission to list the directory.
var directoryLookups = make(chan struct{}, 8)

func prepareExecDirectory(ctx context.Context, cmd *exec.Cmd, path string) (func(), error) {
	if path == "" {
		return func() {}, nil
	}
	select {
	case directoryLookups <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	type opened struct {
		fd  int
		err error
	}
	ready := make(chan opened)
	go func() {
		defer func() { <-directoryLookups }()
		fd, err := unix.Open(path, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		select {
		case ready <- opened{fd, err}:
		case <-ctx.Done():
			if err == nil {
				unix.Close(fd)
			}
		}
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case result := <-ready:
		if result.err != nil {
			return nil, &os.PathError{Op: "open working directory", Path: path, Err: result.err}
		}
		cmd.Dir = "/proc/self/fd/" + strconv.Itoa(result.fd)
		return func() { unix.Close(result.fd) }, nil
	}
}
