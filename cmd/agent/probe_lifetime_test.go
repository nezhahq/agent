package main

import (
	"context"
	"errors"
	pb "github.com/nezhahq/agent/proto"
	"google.golang.org/grpc"
	"net/http"
	"testing"
	"testing/synctest"
	"time"
)

func TestProbeDiagnosticsExcludeRemoteText(t *testing.T) {
	old := httpClient
	defer func() { httpClient = old }()
	httpClient = &http.Client{Transport: httpProbeResponseTransport(func(*http.Request) (*http.Response, error) { return nil, errors.New("private service text") })}
	result := &pb.TaskResult{}
	handleHttpGetTaskWithConfig(taskFeatureGates{}, &pb.Task{Data: "https://example.test/private"}, result)
	if result.Successful || result.Data != "HTTP request failed" {
		t.Errorf("unexpected diagnostic: %q", result.Data)
	}
}

type stalledStateClient struct{ pb.NezhaServiceClient }

func (stalledStateClient) ReportSystemState(ctx context.Context, _ ...grpc.CallOption) (pb.NezhaService_ReportSystemStateClient, error) {
	select {
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	case <-time.After(time.Minute):
		return nil, errors.New("no deadline")
	}
}
func TestReportConstructionBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newConnectionSession(context.Background())
		defer s.cancelStream(context.Canceled)
		_, err := openReportState(s, stalledStateClient{})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
	})
}
