//go:build !linux && !darwin && !freebsd

package main

import (
	"context"
	"os/exec"
)

func waitTaskProcess(ctx context.Context, cmd *exec.Cmd, killGroup func()) <-chan error {
	done := make(chan error, 1)
	go func() {
		waited := make(chan error, 1)
		go func() { waited <- cmd.Wait() }()
		select {
		case err := <-waited:
			killGroup()
			done <- err
		case <-ctx.Done():
			killGroup()
			done <- <-waited
		}
	}()
	return done
}
