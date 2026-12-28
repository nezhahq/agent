//go:build unix

package main

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

var execUpdatedBinary = unix.Exec

func exitAfterUpdate() {
	prepareForUpdateRestart()
	execPath, err := resolveUpdatedExecutable()
	if err == nil && execPath == "" {
		err = errors.New("empty executable path")
	}
	if err == nil {
		if err = execUpdatedBinary(execPath, buildUpdateExecArgs(execPath, os.Args), os.Environ()); err == nil {
			return
		}
	}
	printf("重新拉起更新后的 Agent 失败，回退为退出重启: %v", err)
	exitUpdatedProcess(1)
}
