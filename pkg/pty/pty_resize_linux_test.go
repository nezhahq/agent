//go:build linux

package pty

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestWindowSizeKeepsTransferNonblocking(t *testing.T) {
	terminal, err := Start()
	if err != nil {
		t.Fatal(err)
	}
	defer terminal.Close()
	transfer, err := terminal.(*Pty).transfer.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	assertNonblocking := func(operation string) {
		t.Helper()
		var flags, descriptorFlags int
		var flagErr error
		if err := transfer.Control(func(fd uintptr) {
			flags, flagErr = unix.FcntlInt(fd, unix.F_GETFL, 0)
			if flagErr == nil {
				descriptorFlags, flagErr = unix.FcntlInt(fd, unix.F_GETFD, 0)
			}
		}); err != nil {
			t.Fatal(err)
		}
		if flagErr != nil {
			t.Fatal(flagErr)
		}
		if descriptorFlags&unix.FD_CLOEXEC == 0 {
			t.Errorf("%s left the transfer descriptor inheritable", operation)
		}
		if flags&unix.O_NONBLOCK == 0 {
			t.Errorf("%s left the terminal transfer descriptor in blocking mode", operation)
		}
	}
	assertNonblocking("startup")
	if err := terminal.Setsize(121, 42); err != nil {
		t.Fatal(err)
	}
	assertNonblocking("resize")
	cols, rows, err := terminal.Getsize()
	if err != nil || cols != 121 || rows != 42 {
		t.Fatalf("size = %dx%d, %v; want 121x42", cols, rows, err)
	}
	assertNonblocking("read size")
}
