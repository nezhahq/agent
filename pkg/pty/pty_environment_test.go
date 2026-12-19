//go:build !windows

package pty

import (
	"slices"
	"testing"
)

func TestTerminalEnvironmentOverridesCapabilitiesWithoutDuplicates(t *testing.T) {
	environment := terminalEnvironment([]string{
		"PATH=/usr/bin",
		"NZ_CLIENT_SECRET=test-only",
		"NZ_client_secret=test-only",
		"NZ_USER_LABEL=production",
		"TERM=dumb",
		"COLORTERM=old",
		"TERM_PROGRAM=old",
		"LANG=en_US.UTF-8",
	})

	if slices.Contains(environment, "NZ_CLIENT_SECRET=test-only") || slices.Contains(environment, "NZ_client_secret=test-only") {
		t.Fatal("agent credentials must not be inherited by a shell")
	}
	for _, expected := range []string{
		"NZ_USER_LABEL=production",
		"PATH=/usr/bin",
		"LANG=en_US.UTF-8",
		"TERM=xterm-256color",
		"COLORTERM=truecolor",
		"TERM_PROGRAM=Nezha",
	} {
		if !slices.Contains(environment, expected) {
			t.Errorf("terminal environment missing %q: %v", expected, environment)
		}
	}
	for _, key := range []string{"TERM=", "COLORTERM=", "TERM_PROGRAM="} {
		count := 0
		for _, item := range environment {
			if len(item) >= len(key) && item[:len(key)] == key {
				count++
			}
		}
		if count != 1 {
			t.Errorf("terminal environment contains %d %s entries: %v", count, key, environment)
		}
	}
}
