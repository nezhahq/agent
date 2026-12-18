package main

import (
	"context"
	"os/exec"
	"time"

	"golang.org/x/sys/unix"
)

// Hold the leader as a waitable zombie until group cleanup is complete. Once
// Wait reaps it the numeric group ID may belong to an unrelated process.
func waitTaskProcess(ctx context.Context, cmd *exec.Cmd, killGroup func()) <-chan error {
	done := make(chan error, 1)
	go func() {
		exited := make(chan error, 1)
		go func() {
			var info unix.Siginfo
			for {
				err := unix.Waitid(unix.P_PID, cmd.Process.Pid, &info, unix.WEXITED|unix.WNOWAIT, nil)
				if err != unix.EINTR {
					exited <- err
					return
				}
			}
		}()
		select {
		case err := <-exited:
			if err == nil {
				killGroup()
			} else {
				_ = cmd.Process.Kill()
			}
		case <-ctx.Done():
			killGroup()
			<-exited
		}
		err := cmd.Wait()
		if cmd.SysProcAttr != nil && cmd.SysProcAttr.Setsid && cmd.Process.Pid > 1 {
			reapAdoptedTaskChildren(cmd.Process.Pid)
		}
		done <- err
	}()
	return done
}

// As PID 1 or a subreaper, we inherit children of the former leader. Never
// use wait(-1): each other task owns its own exit status. ECHILD is normal.
func reapAdoptedTaskChildren(pgid int) {
	deadline := time.Now().Add(150 * time.Millisecond)
	for time.Now().Before(deadline) {
		pid, err := unix.Wait4(-pgid, nil, unix.WNOHANG, nil)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return
		}
		if pid == 0 {
			time.Sleep(time.Millisecond)
		}
	}
}
