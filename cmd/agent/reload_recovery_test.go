package main

import (
	"testing"
	"time"

	"github.com/nezhahq/agent/model"
	pb "github.com/nezhahq/agent/proto"
)

func TestTransferCancellationRetainsEarlierOrdinaryEdits(t *testing.T) {
	restoreRuntimeConfigSnapshot(t)
	clearReloadTimer()
	defer clearReloadTimer()
	publishRuntimeConfig(model.AgentConfig{Server: "dashboard.test:443", ClientSecret: "original", UUID: "00000000-0000-0000-0000-000000000001", TLS: true})
	for _, edit := range []struct {
		transfer bool
		body     string
	}{
		{false, `{"debug":true}`}, {false, `{"report_delay":4}`},
		{true, `{"client_secret":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","disable_nat":true}`},
		{true, `{"client_secret":"original"}`},
	} {
		var result pb.TaskResult
		handler := handleApplyConfigTask
		if edit.transfer {
			handler = handleServerTransferApplyTask
		}
		handler(&pb.Task{Data: edit.body}, &result)
		if !result.Successful {
			t.Fatal(result.Data)
		}
	}
	reloadMu.Lock()
	defer reloadMu.Unlock()
	if pendingEdit == nil || !pendingEdit.Debug || pendingEdit.ReportDelay != 4 {
		t.Fatal("transfer cancel discarded accepted ordinary edits")
	}
	if pendingEdit.DisableNat || pendingEdit.ClientSecret != "original" {
		t.Fatal("cancel retained transferred settings")
	}
}

func TestReloadFailureAllowsReportAndRetry(t *testing.T) {
	restoreRuntimeConfigSnapshot(t)
	clearReloadTimer()
	defer clearReloadTimer()
	cfg := model.AgentConfig{Server: "dashboard.test:443", ClientSecret: "original", UUID: "00000000-0000-0000-0000-000000000001", TLS: true}
	publishRuntimeConfig(cfg)
	reloadMu.Lock()
	active := time.AfterFunc(time.Hour, func() {})
	defer active.Stop()
	reloadTimer = active
	reloadIsTransfer = true
	reloadMu.Unlock()
	applyPendingReload(active, cfg)
	var report pb.TaskResult
	handleReportConfigTaskWithConfig(&cfg, &report)
	if !report.Successful {
		t.Error("failed save blocked config reads")
	}
	var retry pb.TaskResult
	handleApplyConfigTask(&pb.Task{Data: `{"debug":true}`}, &retry)
	if !retry.Successful {
		t.Error("failed save blocked retry")
	}
}
func TestTransferCancelPreservesExistingSecretAndRejectsEnvironmentConflicts(t *testing.T) {
	restoreRuntimeConfigSnapshot(t)
	clearReloadTimer()
	defer clearReloadTimer()
	cfg := model.AgentConfig{Server: "dashboard.test:443", ClientSecret: "original", UUID: "00000000-0000-0000-0000-000000000001", TLS: true}
	publishRuntimeConfig(cfg)
	const rotation = `{"client_secret":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`
	var result pb.TaskResult
	handleServerTransferApplyTask(&pb.Task{Data: rotation}, &result)
	if !result.Successful {
		t.Fatal(result.Data)
	}
	var cancel pb.TaskResult
	handleServerTransferApplyTask(&pb.Task{Data: `{"client_secret":"original"}`}, &cancel)
	if !cancel.Successful {
		t.Error("existing hand-selected secret rejected on cancel")
	}
	clearReloadTimer()
	t.Setenv("NZ_TLS", "false")
	var conflict pb.TaskResult
	handleServerTransferApplyTask(&pb.Task{Data: rotation}, &conflict)
	if conflict.Successful || reloadPending() {
		t.Error("environment override would undo transfer on restart")
	}
}
