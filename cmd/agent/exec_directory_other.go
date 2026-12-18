//go:build !linux

package main

import (
	"context"
	"os/exec"
)

func prepareExecDirectory(ctx context.Context, cmd *exec.Cmd, path string) (func(), error) {
	cmd.Dir = path
	return func() {}, ctx.Err()
}
