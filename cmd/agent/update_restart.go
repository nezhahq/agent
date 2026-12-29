package main

import (
	"context"
	"os"
)

var exitUpdatedProcess = os.Exit

var closeActiveSessionForUpdate = func() {
	if session := activeSession.Swap(nil); session != nil {
		session.signalExit(context.Canceled)
		session.cancelLongLivedTasks(context.Canceled)
	}
}

var resolveUpdatedExecutable = func() (string, error) {
	if executablePath != "" {
		return executablePath, nil
	}
	return os.Executable()
}

func prepareForUpdateRestart() bool {
	closeActiveSessionForUpdate()
	return agentProcesses.stopAndWait()
}

func buildUpdateExecArgs(execPath string, args []string) []string {
	if len(args) > 0 {
		return args
	}
	return []string{execPath}
}
