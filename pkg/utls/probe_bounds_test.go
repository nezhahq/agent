package utls

import (
	"net/http"
	"testing"

	"golang.org/x/net/http2"
)

func TestProbeTransportResourceLimits(t *testing.T) {
	r := &uTLSHTTPRoundTripperImpl{}
	r.init()
	h1 := r.httpsH1Transport.(*http.Transport)
	h2 := r.httpsH2Transport.(*http2.Transport)
	if h1.MaxResponseHeaderBytes == 0 || h1.MaxResponseHeaderBytes > 1<<20 || h1.IdleConnTimeout <= 0 || !h1.DisableCompression {
		t.Error("HTTP/1 transport lacks resource bounds")
	}
	if h2.MaxDecoderHeaderTableSize == 0 || h2.MaxDecoderHeaderTableSize > 256 || h2.MaxReadFrameSize != 16384 {
		t.Errorf("probe HPACK table = %d, frame = %d", h2.MaxDecoderHeaderTableSize, h2.MaxReadFrameSize)
	}
	if h2.MaxHeaderListSize == 0 || h2.MaxHeaderListSize > 1<<20 || h2.IdleConnTimeout <= 0 || !h2.DisableCompression || h2.DialTLSContext == nil {
		t.Error("HTTP/2 transport lacks resource bounds")
	}
}
