package pty

import (
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestCloseTerminatesSeparateTerminalJobGroup(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Fatal(err)
	}
	shells := defaultShells
	defaultShells = []string{"bash"}
	defer func() { defaultShells = shells }()
	terminal, err := Start()
	if err != nil {
		t.Fatal(err)
	}
	closed := false
	defer func() {
		if !closed {
			terminal.Close()
		}
	}()
	path := filepath.Join(t.TempDir(), "job.pid")
	if _, err := terminal.Write([]byte("set -m; (trap '' HUP; exec sleep 30) & echo $! > '" + path + "'\n")); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	var pid int
	for time.Now().Before(deadline) {
		data, _ := os.ReadFile(path)
		pid, _ = strconv.Atoi(strings.TrimSpace(string(data)))
		if pid > 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if pid <= 1 {
		t.Fatal("missing job pid")
	}
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	defer unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0)
	if pgid, err := unix.Getpgid(pid); err != nil || pgid != pid {
		t.Fatalf("not an independent job: %d %v", pgid, err)
	}
	closed = true
	_ = terminal.Close()
	if n, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 1000); err != nil || n != 1 {
		t.Fatalf("terminal job survived close: %v", err)
	}
}
