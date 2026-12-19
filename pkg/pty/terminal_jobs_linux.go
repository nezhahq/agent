package pty

import (
	"golang.org/x/sys/unix"
	"os"
	"strconv"
)

// Interactive shells put foreground and background jobs in separate groups.
// Signal only processes in this PTY session, pinning their identity before
// checking membership. Do not signal arbitrary process IDs after a proc scan.
func stopTerminalJobs(leader int) {
	if leader <= 1 {
		return
	}
	sid, err := unix.Getsid(leader)
	if err != nil || sid != leader {
		return
	}
	proc, err := os.Open("/proc")
	if err != nil {
		return
	}
	defer proc.Close()
	for {
		names, readErr := proc.Readdirnames(128)
		for _, name := range names {
			pid, err := strconv.Atoi(name)
			if err != nil || pid <= 1 || pid == leader {
				continue
			}
			if sid, err := unix.Getsid(pid); err != nil || sid != leader {
				continue
			}
			fd, err := unix.PidfdOpen(pid, 0)
			if err != nil {
				continue
			}
			if sid, err := unix.Getsid(pid); err == nil && sid == leader {
				_ = unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0)
			}
			unix.Close(fd)
		}
		if readErr != nil {
			return
		}
	}
}
