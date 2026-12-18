package main

import (
	"testing"

	"github.com/nezhahq/agent/model"
)

func TestScheduledSelfUpdateUsesRuntimePolicy(t *testing.T) {
	restoreRuntimeConfigSnapshot(t)
	calls := 0
	update := func(config updateConfigTuple, useLocalVersion bool) bool {
		calls++
		if !config.useAtomGitToUpgrade || !useLocalVersion {
			t.Errorf("scheduled update used the wrong config: %+v, useLocalVersion = %t", config, useLocalVersion)
		}
		return true
	}
	publishRuntimeConfig(model.AgentConfig{DisableAutoUpdate: true})
	if checkScheduledSelfUpdate(update) || calls != 0 {
		t.Fatal("automatic update ran while disabled")
	}
	publishRuntimeConfig(model.AgentConfig{UseAtomGitToUpgrade: true, DisableForceUpdate: true})
	if !checkScheduledSelfUpdate(update) || calls != 1 {
		t.Fatal("automatic update did not resume, or was incorrectly blocked by the forced-update setting")
	}
	publishRuntimeConfig(model.AgentConfig{DisableAutoUpdate: true})
	if checkScheduledSelfUpdate(update) || calls != 1 {
		t.Fatal("automatic update ignored the runtime disable")
	}
}
