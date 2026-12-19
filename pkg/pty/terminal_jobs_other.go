//go:build !linux && !windows

package pty

import "syscall"

// Let the interactive shell relay hangup to its own job table.
func stopTerminalJobs(leader int) {
	if leader > 1 {
		_ = syscall.Kill(leader, syscall.SIGHUP)
	}
}
