//go:build !linux && !windows

package pty

import (
	"os"

	opty "github.com/creack/pty"
)

func terminalWindowSize(tty *os.File) (*opty.Winsize, error) {
	return opty.GetsizeFull(tty)
}

func setTerminalWindowSize(tty *os.File, size *opty.Winsize) error {
	return opty.Setsize(tty, size)
}
