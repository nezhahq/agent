package main

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

func TestShutdownGraceBoundsStuckStreamHandler(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newConnectionSession(context.Background())
		release := make(chan struct{})
		defer close(release)
		if !s.startLongLivedStreamTask(func(context.Context) {
			select {
			case <-release:
			case <-time.After(time.Minute):
			}
		}) {
			t.Fatal("stream not registered")
		}
		grace, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		start := time.Now()
		s.stopAndWait(grace, context.Canceled)
		if elapsed := time.Since(start); elapsed != time.Second || s.streamContext.Err() == nil || s.longLivedStreamTasks.activeCount() != 1 {
			t.Fatalf("shutdown elapsed=%v stream=%v active=%d", elapsed, s.streamContext.Err(), s.longLivedStreamTasks.activeCount())
		}
	})
}
