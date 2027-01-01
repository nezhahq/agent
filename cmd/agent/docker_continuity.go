package main

import (
	"context"
	"errors"
	"io"
	"os"
	"time"

	"github.com/nezhahq/agent/model"
	"github.com/nezhahq/agent/pkg/dockerdiscovery"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Owned by the connection loop. Only the event reader and verified start
// cache can bridge a short transport outage. Never retain a sender, task
// stream, operation queue, confirmation or dashboard snapshot here.
type dockerContinuity struct {
	watch       *dockerWatch
	defaultSeen bool
}
type dockerWatch struct {
	defaultSeen *bool
	socket      string
	source      os.FileInfo
	proxy       bool
	config      *model.AgentConfig
	signals     *dockerdiscovery.Signals
	mode        chan bool
	dirty       chan struct{}
	done        chan struct{}
	cancel      context.CancelFunc
	expiry      *time.Timer
}

func (c *dockerContinuity) close() {
	if c == nil || c.watch == nil {
		return
	}
	w := c.watch
	c.watch = nil
	if w.expiry != nil {
		w.expiry.Stop()
	}
	w.cancel()
	<-w.done
}
func (w *dockerWatch) eligible(socket string) bool {
	_, proxy := os.LookupEnv("NDM_DOCKER_PROXY")
	info, err := os.Stat(socket)
	return err == nil && w.source != nil && w.socket == socket && proxy == w.proxy && w.config == loadRuntimeConfig() && os.SameFile(w.source, info)
}

// Called only after all session daemons have drained. Retry failures cannot
// extend the lease. A local stream gap during the lease also cancels it.
func (c *dockerContinuity) disconnect(cause error) {
	w := c.watch
	if w == nil {
		return
	}
	code := status.Code(cause)
	if !(code == codes.Unavailable || code == codes.DeadlineExceeded || errors.Is(cause, io.EOF)) || !w.eligible(discoverySocket()) {
		c.close()
		return
	}
	if w.expiry == nil {
		if !w.signals.Park(w.cancel) {
			c.close()
			return
		}
		w.expiry = time.AfterFunc(45*time.Second, w.cancel)
	}
}

func (c *dockerContinuity) acquire(socket string, d *dockerSession) *dockerWatch {
	if w := c.watch; w != nil && w.expiry != nil && w.expiry.Stop() && w.eligible(socket) && len(w.mode) == 0 && w.signals.Resume() {
		w.expiry = nil
		// An authoritative list always follows, even on a warm connection.
		select {
		case <-w.dirty:
		default:
		}
		d.resumed = true
		return w
	}
	c.close()
	ctx, cancel := context.WithCancel(context.Background())
	w := &dockerWatch{defaultSeen: &c.defaultSeen, socket: socket, cancel: cancel, mode: make(chan bool, 2), dirty: make(chan struct{}, 1), done: make(chan struct{})}
	w.signals = new(dockerdiscovery.Signals)
	w.source, _ = os.Stat(socket)
	_, w.proxy = os.LookupEnv("NDM_DOCKER_PROXY")
	w.config = loadRuntimeConfig()
	c.watch = w
	go func() { defer close(w.done); dockerdiscovery.Watch(ctx, socket, w.mode, w.dirty, w.signals) }()
	return w
}
