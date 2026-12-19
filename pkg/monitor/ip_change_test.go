package monitor

import (
	"context"
	"testing"
	"time"

	"github.com/nezhahq/agent/model"
)

func TestFetchIPRecoveryAfterDashboardAddressFallback(t *testing.T) {
	saved := captureMonitorTestState()
	defer saved.restore()
	fetchIPProbe = func(_ context.Context, _ []string, v6 bool) string {
		if v6 {
			return ""
		}
		return "192.0.2.5"
	}
	retryTimes = 0
	if result := FetchIP(nil, false); result == nil || result.Ip.Ipv4 != "192.0.2.5" {
		t.Fatal("missing initial address")
	}
	MarkGeoIPReported("US")
	retryTimes = 3
	latestRetryAt = time.Now()
	failedStartedAt = latestRetryAt.Add(-time.Minute)
	if result := FetchIP(nil, false); result == nil || result.Ip.Ipv4 != "" || result.Ip.Ipv6 != "" {
		t.Fatal("missing connection-address fallback")
	}
	MarkGeoIPReported("US")
	latestRetryAt = latestRetryAt.Add(-time.Hour)
	failedStartedAt = latestRetryAt.Add(-time.Minute)
	if result := FetchIP(nil, false); result == nil || result.Ip.Ipv4 != "192.0.2.5" || !GeoIPChanged() {
		t.Fatal("recovery did not replace fallback with the original address")
	}
}

func TestFetchIPDetectsSecondaryAddressAndDoesNotReplayEmptyResult(t *testing.T) {
	saved := captureMonitorTestState()
	defer saved.restore()
	ipv4, ipv6 := "192.0.2.1", "2001:db8::1"
	fetchIPProbe = func(_ context.Context, _ []string, isV6 bool) string {
		if isV6 {
			return ipv6
		}
		return ipv4
	}
	cfg := &model.AgentConfig{}
	if result := FetchIP(cfg, false); result == nil || result.Ip.Ipv6 != ipv6 {
		t.Fatal("missing initial IP")
	}
	MarkGeoIPReported("US")
	if result := FetchIP(cfg, false); result == nil || GeoIPChanged() {
		t.Fatal("unchanged address reported as changed")
	}
	ipv6 = "2001:db8::2"
	if result := FetchIP(cfg, false); result == nil || !GeoIPChanged() {
		t.Error("secondary IP change not reported")
	}
	ipv4, ipv6 = "", ""
	if result := FetchIP(cfg, false); result != nil {
		t.Error("cached address turned a failed lookup into a successful empty result")
	}
}
