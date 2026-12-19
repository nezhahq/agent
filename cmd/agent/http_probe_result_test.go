package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/nezhahq/agent/model"
	pb "github.com/nezhahq/agent/proto"
	"google.golang.org/protobuf/proto"
)

func TestHTTPProbeDebugLogOmitsCredentials(t *testing.T) {
	previousClient, previousPrintf := httpClient, printf
	t.Cleanup(func() { httpClient, printf = previousClient, previousPrintf })
	var log strings.Builder
	printf = func(format string, args ...any) { fmt.Fprintf(&log, format, args...) }
	httpClient = &http.Client{Transport: httpProbeResponseTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.User.Username() != "user" || req.URL.Query().Get("key") != "test-only" {
			t.Fatal("redaction must not change request credentials")
		}
		return &http.Response{StatusCode: 204, Body: http.NoBody, Request: req}, nil
	})}
	var result pb.TaskResult
	handleHttpGetTaskWithConfig(taskFeatureGates{}, &pb.Task{Data: "https://user:test-only@example.test/private?key=test-only"}, &result)
	if !result.Successful || log.String() != "HTTP-GET Task: https://example.test" {
		t.Fatal("expected successful probe and origin-only log")
	}
}

type httpProbeResponseTransport func(*http.Request) (*http.Response, error)

func (transport httpProbeResponseTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return transport(req)
}

func TestHTTPProbeResultStaysSerializable(t *testing.T) {
	expires := time.Date(2028, time.July, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name       string
		statusCode int
		status     string
		issuer     string
		wantData   string
		wantSuffix string
	}{
		{name: "normal failure retains diagnostic", statusCode: 503, status: "503 Service Unavailable", wantData: "\n应用错误: 503 Service Unavailable"},
		{name: "failure is valid UTF-8", statusCode: 503, status: "503 \xff", wantData: "\n应用错误: 503 �"},
		{name: "long failure is bounded", statusCode: 503, status: "503 " + strings.Repeat("测", 2<<20), wantSuffix: "…"},
		{name: "normal certificate data is unchanged", statusCode: 200, issuer: "Example CA", wantData: "Example CA|" + expires.String()},
		{name: "long issuer retains expiry", statusCode: 200, issuer: strings.Repeat("测", 2<<20), wantSuffix: "…|" + expires.String()},
		{name: "HTTP without TLS", statusCode: 204, wantData: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			previous := httpClient
			httpClient = &http.Client{Transport: httpProbeResponseTransport(func(req *http.Request) (*http.Response, error) {
				response := &http.Response{StatusCode: tc.statusCode, Status: tc.status, Body: io.NopCloser(strings.NewReader("")), Request: req}
				if tc.issuer != "" {
					response.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Issuer: pkix.Name{CommonName: tc.issuer}, NotAfter: expires}}}
				}
				return response, nil
			})}
			t.Cleanup(func() { httpClient = previous })
			var sent *pb.TaskResult
			cancelled := false
			execution := agentTaskExecution{
				send: func(result *pb.TaskResult) error {
					sent = result
					_, err := proto.Marshal(result)
					return err
				},
				cancel: func() { cancelled = true },
			}
			execution.runAgentTask(context.Background(), &model.AgentConfig{}, &pb.Task{Id: 12, Type: model.TaskTypeHTTPGet, Data: "https://example.test/"})
			if sent == nil || sent.Id != 12 || sent.Type != model.TaskTypeHTTPGet || sent.Successful != (tc.statusCode < 400) || cancelled {
				t.Fatal("HTTP probe did not send the expected task result without cancelling the stream")
			}
			if !utf8.ValidString(sent.Data) || proto.Size(sent) > 9<<10 {
				t.Errorf("probe result must be valid UTF-8 and bounded; encoded size = %d", proto.Size(sent))
			}
			if tc.wantSuffix != "" {
				if !strings.HasSuffix(sent.Data, tc.wantSuffix) {
					t.Errorf("probe result lost its expected suffix %q", tc.wantSuffix)
				}
			} else if sent.Data != tc.wantData {
				t.Errorf("probe result = %q; want %q", sent.Data, tc.wantData)
			}
		})
	}
}
