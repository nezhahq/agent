package main

import (
	"golang.org/x/sys/unix"
	"os"
)

// A pipe read can be pinned inside a filesystem splice even when the pipe
// itself is nonblocking. A stream socket keeps the reader independently
// pollable and cancellable. The child still receives a blocking output fd.
func taskOutputPipe() (*os.File, *os.File, error) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	if err := unix.SetNonblock(pair[0], true); err != nil {
		unix.Close(pair[0])
		unix.Close(pair[1])
		return nil, nil, err
	}
	if err := unix.Shutdown(pair[0], unix.SHUT_WR); err != nil {
		unix.Close(pair[0])
		unix.Close(pair[1])
		return nil, nil, err
	}
	return os.NewFile(uintptr(pair[0]), "task-output-reader"), os.NewFile(uintptr(pair[1]), "task-output-writer"), nil
}
