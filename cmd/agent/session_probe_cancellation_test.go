package main

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nezhahq/agent/model"
	pb "github.com/nezhahq/agent/proto"
)

func TestSessionExitCancelsActiveProbe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		old := httpClient
		defer func() { httpClient = old }()
		session := newConnectionSession(t.Context())
		started := make(chan struct{})
		observed := make(chan error, 1)
		httpClient = &http.Client{Transport: httpProbeResponseTransport(func(r *http.Request) (*http.Response, error) {
			close(started)
			select {
			case <-r.Context().Done():
				observed <- r.Context().Err()
				return nil, r.Context().Err()
			case <-time.After(time.Minute):
				observed <- nil
				return nil, errors.New("expired")
			}
		})}
		done := make(chan *pb.TaskResult, 1)
		go func() {
			done <- doTaskWithSnapshot(session.exitContext, &model.AgentConfig{}, &pb.Task{Type: model.TaskTypeHTTPGet, Data: "https://example.test/"})
		}()
		<-started
		session.signalExit(context.Canceled)
		if err := <-observed; !errors.Is(err, context.Canceled) {
			t.Errorf("HTTP request outlived its session: %v", err)
		}
		if result := <-done; result.Successful || result.Data == "" {
			t.Fatalf("canceled probe result: %v", result)
		}
	})
}

func TestCanceledSessionDoesNotStartOneShotWork(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, kind := range []uint64{model.TaskTypeHTTPGet, model.TaskTypeICMPPing, model.TaskTypeTCPPing, model.TaskTypeFsRead, model.TaskTypeFsList, model.TaskTypeUpgrade} {
		task := &pb.Task{Id: 23, Type: kind}
		result := doTaskWithSnapshot(ctx, &model.AgentConfig{DisableForceUpdate: true}, task)
		if result == nil || result.Successful || result.Id != task.Id || result.Type != kind || result.Data != "task cancelled" {
			t.Errorf("canceled task type %d was dispatched: %v", kind, result)
		}
	}
}
