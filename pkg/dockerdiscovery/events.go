package dockerdiscovery

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"time"
)

// Reject a partial lifecycle record before announcing a dirty list. An
// uninterrupted subscription is the basis for reusing verified start times.
func parseEvent(line []byte, hint *signalEvent) (bool, error) {
	if err := json.Unmarshal(line, hint); err != nil || hint.Type == "" || hint.Action == "" {
		return false, errUnavailable
	}
	if hint.Type != "container" {
		return false, nil
	}
	action, _, _ := strings.Cut(hint.Action, ":")
	switch action {
	case "create", "start", "stop", "kill", "die", "destroy", "rename", "restart", "pause", "unpause", "update", "health_status", "oom":
		return true, nil
	}
	return false, nil
}

func events(ctx context.Context, socket string, signal func(bool), dirty chan<- struct{}, signals ...*Signals) {
	if !filepath.IsAbs(socket) {
		return
	}
	endpoint := "http://docker/events?filters=" + url.QueryEscape(`{"type":["container"]}`)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return
	}
	resp, err := localClient(socket).Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return
	}
	if len(signals) == 1 && signals[0] != nil {
		signals[0].subscribed()
	}
	signal(true)
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(nil, maxBody+1)
	for scanner.Scan() {
		var event signalEvent
		changed, err := parseEvent(scanner.Bytes(), &event)
		if err != nil {
			return
		}
		if changed {
			if len(signals) == 1 && signals[0] != nil {
				signals[0].record(event, time.Now())
			}
			select {
			case dirty <- struct{}{}:
			default:
			}
		}
	}
	if errors.Is(scanner.Err(), bufio.ErrTooLong) {
		log.Printf("Docker event exceeds %d bytes, resetting stream", maxBody)
	}
}

// Watch reconnects independently of reconciliation. Coalesce event bursts
// into one pending hint. A short successful handshake does not reset backoff.
func Watch(ctx context.Context, socket string, mode chan<- bool, dirty chan<- struct{}, signals ...*Signals) {
	delay := time.Second
	var known, active bool
	signal := func(up bool) {
		if known && active == up {
			return
		}
		known, active = true, up
		select {
		case mode <- up:
		case <-ctx.Done():
		}
	}
	for ctx.Err() == nil {
		start := time.Now()
		events(ctx, socket, signal, dirty, signals...)
		if len(signals) == 1 && signals[0] != nil {
			signals[0].disconnected()
		}
		if active && time.Since(start) >= time.Minute {
			delay = time.Second
		}
		signal(false)
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		delay = min(delay*2, time.Minute)
	}
}
