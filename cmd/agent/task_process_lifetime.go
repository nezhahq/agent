package main

import (
	"context"
	"sync"
	"time"
)

// Service shutdown must cancel and join command owners before os.Exit. A
// process group alone does not provide parent-death cleanup on Unix.
type taskProcessLifetime struct {
	mu      sync.Mutex
	closing bool
	ctx     context.Context
	cancel  context.CancelFunc
	running sync.WaitGroup
}

var agentProcesses = new(taskProcessLifetime)

func (l *taskProcessLifetime) begin(parent context.Context) (context.Context, func(), bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closing || parent.Err() != nil {
		return nil, nil, false
	}
	if l.ctx == nil {
		l.ctx, l.cancel = context.WithCancel(context.Background())
	}
	l.running.Add(1)
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(l.ctx, cancel)
	return ctx, func() { stop(); cancel(); l.running.Done() }, true
}

func (l *taskProcessLifetime) stop() {
	l.stopAndWait()
}

func (l *taskProcessLifetime) stopAndWait() bool {
	l.mu.Lock()
	l.closing = true
	if l.cancel != nil {
		l.cancel()
	}
	l.mu.Unlock()
	done := make(chan struct{})
	go func() { l.running.Wait(); close(done) }()
	select {
	case <-done:
		return true
	case <-time.After(4 * time.Second):
		return false
	}
}
