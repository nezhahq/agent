package monitor

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nezhahq/agent/model"
)

func TestIPBudgetCancelsBothLookups(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		saved := captureMonitorTestState()
		defer saved.restore()
		old4, old6 := httpClientV4, httpClientV6
		defer func() { httpClientV4, httpClientV6 = old4, old6 }()
		var started, canceled atomic.Int32
		transport := geoIPRoundTripper(func(r *http.Request) (*http.Response, error) {
			started.Add(1)
			select {
			case <-r.Context().Done():
				canceled.Add(1)
			case <-time.After(time.Minute):
			}
			return nil, context.DeadlineExceeded
		})
		httpClientV4 = &http.Client{Transport: transport}
		httpClientV6 = httpClientV4
		result := FetchIP(&model.AgentConfig{CustomIPApi: []string{"https://ip.example.test/one", "https://ip.example.test/two"}}, false)
		synctest.Wait()
		if result != nil || started.Load() != 2 || canceled.Load() != 2 || ipBusy.Load() {
			t.Errorf("result=%v requests=%d canceled=%d busy=%t", result, started.Load(), canceled.Load(), ipBusy.Load())
		}
	})
}

func TestFetchIPSkipsUnsuccessfulAndOversizedReplies(t *testing.T) {
	useGeoIPTransport(t, geoIPRoundTripper(func(r *http.Request) (*http.Response, error) {
		status, body := http.StatusOK, "192.0.2.3"
		switch r.URL.Path {
		case "/error":
			status, body = http.StatusForbidden, "192.0.2.1"
		case "/large":
			body = "ip=192.0.2.2\n" + strings.Repeat("x", geoIPResponseBodyLimit)
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
	}))
	for _, path := range []string{"error", "large"} {
		if ip := fetchIP([]string{"https://ip.example.test/" + path, "https://ip.example.test/ok"}, false); ip != "192.0.2.3" {
			t.Errorf("%s: got %s", path, ip)
		}
	}
}
