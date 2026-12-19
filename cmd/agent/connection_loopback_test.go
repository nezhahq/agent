package main

import (
	"github.com/nezhahq/agent/model"
	"slices"
	"testing"
)

func TestDashboardLoopbackAvoidsPublicResolution(t *testing.T) {
	restoreConnectionGenerationGlobals(t)
	for _, server := range []string{"localhost:5555", "LOCALHOST.:5555", "dns:///localhost:5555", "passthrough:///localhost:5555"} {
		publishRuntimeConfig(model.AgentConfig{Server: server, TLS: true})
		if got := loadConnectionConfigTuple().Server; got != "127.0.0.1:5555" {
			t.Errorf("%q was not pinned to loopback: %q", server, got)
		}
	}
	for _, server := range []string{"localhost.example:5555", "[::1]:5555", "unix:///localhost:5555", "dns:///dashboard.example:5555"} {
		publishRuntimeConfig(model.AgentConfig{Server: server})
		if got := loadConnectionConfigTuple().Server; got != server {
			t.Errorf("%q became %q", server, got)
		}
	}
}

func TestExecEnvironmentPreservesProgramData(t *testing.T) {
	t.Setenv("ProgramData", "system-data")
	t.Setenv("NZ_CLIENT_SECRET", "not-for-child")
	env := mcpExecEnv(nil)
	if !slices.Contains(env, "ProgramData=system-data") || slices.Contains(env, "NZ_CLIENT_SECRET=not-for-child") {
		t.Fatal("invalid child environment policy")
	}
}
