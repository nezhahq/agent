//go:build darwin || freebsd

package main

import (
	"context"
	"golang.org/x/sys/unix"
	"os/exec"
)

// Observe exit without reaping the session leader. A short-lived process may
// already be a zombie at registration time, in which case kqueue reports ESRCH.
func waitTaskProcess(ctx context.Context, cmd *exec.Cmd, killGroup func()) <-chan error {
	done := make(chan error, 1)
	go func() {
		fd, err := unix.Kqueue()
		if err != nil {
			killGroup()
			done <- cmd.Wait()
			return
		}
		defer unix.Close(fd)
		unix.CloseOnExec(fd)
		event := unix.Kevent_t{Filter: unix.EVFILT_PROC, Flags: unix.EV_ADD | unix.EV_ONESHOT, Fflags: unix.NOTE_EXIT}
		unix.SetKevent(&event, cmd.Process.Pid, unix.EVFILT_PROC, unix.EV_ADD|unix.EV_ONESHOT)
		event.Fflags = unix.NOTE_EXIT
		_, err = unix.Kevent(fd, []unix.Kevent_t{event}, nil, nil)
		var events [1]unix.Kevent_t
		for err == nil && ctx.Err() == nil {
			timeout := unix.NsecToTimespec(100000000)
			n, e := unix.Kevent(fd, nil, events[:], &timeout)
			if n > 0 || e != nil && e != unix.EINTR {
				break
			}
		}
		killGroup()
		done <- cmd.Wait()
	}()
	return done
}
