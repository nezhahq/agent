//go:build linux

package pty

import (
	"os"

	opty "github.com/creack/pty"
	"golang.org/x/sys/unix"
)

func terminalWindowSize(tty *os.File) (*opty.Winsize, error) {
	var size *unix.Winsize
	err := terminalSizeIoctl(tty, func(fd int) error {
		var err error
		size, err = unix.IoctlGetWinsize(fd, unix.TIOCGWINSZ)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &opty.Winsize{Rows: size.Row, Cols: size.Col, X: size.Xpixel, Y: size.Ypixel}, nil
}

func setTerminalWindowSize(tty *os.File, size *opty.Winsize) error {
	return terminalSizeIoctl(tty, func(fd int) error {
		return unix.IoctlSetWinsize(fd, unix.TIOCSWINSZ, &unix.Winsize{
			Row: size.Rows, Col: size.Cols, Xpixel: size.X, Ypixel: size.Y,
		})
	})
}

func terminalSizeIoctl(tty *os.File, ioctl func(int) error) error {
	// File.Fd clears O_NONBLOCK, which is shared with the transfer descriptor.
	// Control preserves that flag and keeps the descriptor valid during ioctl.
	conn, err := tty.SyscallConn()
	if err != nil {
		return err
	}
	var ioctlErr error
	if err := conn.Control(func(fd uintptr) { ioctlErr = ioctl(int(fd)) }); err != nil {
		return err
	}
	return ioctlErr
}
