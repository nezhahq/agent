package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nezhahq/agent/pkg/processgroup"
	"golang.org/x/sys/unix"
)

func TestTaskReapsAdoptedGroupMembers(t *testing.T) {
	// Subreaper status affects the whole process. Do not interfere with other tests.
	if os.Getenv("NEZHA_TEST_GROUP_REAPER") != "yes" {
		child := exec.Command(os.Args[0], "-test.run=^TestTaskReapsAdoptedGroupMembers$")
		child.Env = append(os.Environ(), "NEZHA_TEST_GROUP_REAPER=yes")
		if out, err := child.CombinedOutput(); err != nil {
			t.Fatalf("subreaper test: %v: %s", err, out)
		}
		return
	}
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	other := exec.Command("sh", "-c", "exit 17")
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	pidFile := filepath.Join(t.TempDir(), "child.pid")
	cmd := processgroup.NewExecCommand("sh", "-c", `sleep 30 & echo $! > "$1"`, "sh", pidFile)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := <-waitTaskProcess(ctx, cmd, func() { _ = unix.Kill(-cmd.Process.Pid, unix.SIGKILL) }); err != nil {
		t.Fatal(err)
	}
	if err := other.Wait(); err == nil || other.ProcessState == nil || other.ProcessState.ExitCode() != 17 {
		t.Fatalf("unrelated wait: %v", err)
	}
	data, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 1 {
		t.Fatalf("invalid child: %q", data)
	}
	var status unix.WaitStatus
	if got, err := unix.Wait4(pid, &status, unix.WNOHANG, nil); !errors.Is(err, unix.ECHILD) {
		t.Fatalf("group child still waitable: wait4=%d err=%v", got, err)
	}
}
