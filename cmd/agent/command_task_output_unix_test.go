//go:build unix && !aix

package main

import (
	"strings"
	"testing"
	"unicode/utf8"

	pb "github.com/nezhahq/agent/proto"
)

func TestCommandTaskLimitsOutputAndPreservesShellBehavior(t *testing.T) {
	t.Setenv("NZ_CLIENT_SECRET", "test-only")
	t.Setenv("NZ_COMMAND_LABEL", "worker")
	for _, tc := range []struct {
		name, command, want string
		truncated           bool
	}{
		{"shell and environment", `printf '%s:%s' "${NZ_CLIENT_SECRET-unset}" "$NZ_COMMAND_LABEL" | tr a-z A-Z`, "UNSET:WORKER", false},
		{"empty", `printf ''`, "", false},
		{"exact limit", `printf '%1048576s' ''`, strings.Repeat(" ", 1<<20), false},
		{"over limit", `printf '%1048577s' ''`, "", true},
		{"binary output", `printf '\377'`, "�", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var result pb.TaskResult
			handleCommandTaskWithConfig(taskFeatureGates{}, &pb.Task{Data: tc.command}, &result)
			if !result.Successful || !utf8.ValidString(result.Data) {
				t.Fatalf("success=%v valid UTF-8=%v", result.Successful, utf8.ValidString(result.Data))
			}
			if tc.truncated {
				if result.Data != strings.Repeat(" ", 1<<20)+"\n[output truncated]" {
					t.Fatalf("expected bounded output and truncation marker; got %d bytes", len(result.Data))
				}
			} else if result.Data != tc.want {
				t.Fatalf("unexpected command output (%d bytes)", len(result.Data))
			}
		})
	}
}
