package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nezhahq/agent/model"
	pb "github.com/nezhahq/agent/proto"
	"google.golang.org/grpc"
)

type geoIPFallbackClient struct {
	pb.NezhaServiceClient
	reports  []*pb.GeoIP
	failNext bool
}

func (c *geoIPFallbackClient) ReportGeoIP(_ context.Context, report *pb.GeoIP, _ ...grpc.CallOption) (*pb.GeoIP, error) {
	c.reports = append(c.reports, report)
	if c.failNext {
		c.failNext = false
		return nil, errors.New("report unavailable")
	}
	return &pb.GeoIP{CountryCode: "US"}, nil
}

func TestReportGeoIPFallbackAndRecovery(t *testing.T) {
	// Exercise the real monitor cache without carrying its process-wide state
	// or retry timestamps into other session tests.
	const child = "AGENT_TEST_GEOIP_FALLBACK"
	if os.Getenv(child) != "1" {
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestReportGeoIPFallbackAndRecovery$")
		cmd.Env = append(os.Environ(), child+"=1")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("GeoIP report sequence: %v\n%s", err, output)
		}
		return
	}
	const address = "192.0.2.9"
	var unavailable atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if unavailable.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(address))
	}))
	defer server.Close()
	cfg := publishRuntimeConfig(model.AgentConfig{CustomIPApi: []string{server.URL}})
	rpc := &geoIPFallbackClient{}
	client, initialized = rpc, true
	check := func(phase string, success bool, calls int, want string) {
		t.Helper()
		ok := reportGeoIP(t.Context(), cfg, geoIPReportOptions{})
		if ok != success || len(rpc.reports) != calls {
			t.Fatalf("%s: success=%t calls=%d, want %t/%d", phase, ok, len(rpc.reports), success, calls)
		}
		last := rpc.reports[calls-1]
		if last.Ip == nil || last.Ip.Ipv4 != want || last.Ip.Ipv6 != "" || last.Use6 {
			t.Fatalf("%s: unexpected payload %v", phase, last)
		}
	}
	check("initial", true, 1, address)
	unavailable.Store(true)
	start := time.Now()
	check("first miss", false, 1, address)
	time.Sleep(100 * time.Millisecond)
	check("second miss", false, 1, address)
	check("third miss", false, 1, address)
	rpc.failNext = true
	check("first fallback", false, 2, "")
	check("retry fallback", true, 3, "")
	check("unchanged fallback", true, 3, "")
	unavailable.Store(false)
	// The backoff lasts twice the interval between the first and last miss.
	time.Sleep(2 * time.Since(start))
	check("recovered", true, 4, address)
	check("unchanged address", true, 4, address)
}
