package util

import (
	"net/http"
	"testing"
	"time"
)

func TestSingleStackHTTPTransportBounds(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		client := NewSingleStackHTTPClient(20*time.Second, 5*time.Second, 10*time.Second, ipv6)
		transport := client.Transport.(*http.Transport)
		if transport.MaxResponseHeaderBytes <= 0 || transport.MaxResponseHeaderBytes > 64<<10 {
			t.Errorf("ipv6=%v: response header budget = %d", ipv6, transport.MaxResponseHeaderBytes)
		}
		for phase, timeout := range map[string]time.Duration{"handshake": transport.TLSHandshakeTimeout, "idle": transport.IdleConnTimeout} {
			if timeout <= 0 || timeout > client.Timeout {
				t.Errorf("ipv6=%v: %s timeout = %s", ipv6, phase, timeout)
			}
		}
	}
}
