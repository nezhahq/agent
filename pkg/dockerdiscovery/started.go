package dockerdiscovery

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"time"
)

const startPath = "/ndm/started/"
const startBatch = 32

// Never unmarshal Inspect into the control model or forward its response.
// The private proxy API has a distinct path and returns only Unix seconds.
func readStart(ctx context.Context, socket, id string, viaProxy bool) (int64, int) {
	if !validID(id) || !filepath.IsAbs(socket) {
		return 0, 0
	}
	path, limit := "/containers/"+id+"/json", 1<<20
	if viaProxy {
		path, limit = startPath+id, 32
	}
	ctx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+path, nil)
	if err != nil {
		return 0, 0
	}
	res, err := localClient(socket).Do(req)
	if err != nil {
		return 0, 0
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return 0, res.StatusCode
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, int64(limit+1)))
	if err != nil || len(b) > limit {
		return 0, 0
	}
	if viaProxy {
		var stamp int64
		if json.Unmarshal(b, &stamp) != nil || stamp <= 0 || stamp > time.Now().Unix() {
			return 0, 0
		}
		return stamp, http.StatusOK
	}
	var v struct {
		ID    string
		State struct {
			Running           bool
			Status, StartedAt string
		}
	}
	if json.Unmarshal(b, &v) != nil || v.ID != id || !v.State.Running || v.State.Status != "running" {
		return 0, 0
	}
	at, err := time.Parse(time.RFC3339Nano, v.State.StartedAt)
	if err != nil || at.Unix() <= 0 || at.After(time.Now()) {
		return 0, 0
	}
	return at.Unix(), http.StatusOK
}

// Independent from crash and restart evidence. An entry's identity is also
// the in-flight token: a lifecycle event or stream loss revokes it.
type startEntry struct {
	started int64
	next    time.Time
	delay   time.Duration
}

// Called only by the serialized delta sampler. Cache only while we have a
// continuous event subscription. Without it a restart can be invisible in
// two consecutive running lists, so leave uptime unknown until reconnect.
func (s *Signals) Backfill(ctx context.Context, socket string, proxy bool, rows []Container) time.Duration {
	s.mu.Lock()
	if !s.connected || len(rows) > 512 {
		s.mu.Unlock()
		return 0
	}
	now := time.Now()
	if now.Before(s.blocked) {
		s.mu.Unlock()
		return s.blocked.Sub(now)
	}
	running := make(map[string]bool, len(rows))
	for _, r := range rows {
		if r.State == "running" {
			running[r.ID] = true
		}
	}
	for id := range s.starts {
		if !running[id] {
			delete(s.starts, id)
		}
	}
	if s.starts == nil {
		s.starts = make(map[string]*startEntry)
	}
	budget, cancel := context.WithTimeout(ctx, 400*time.Millisecond)
	defer cancel()
	defer s.mu.Unlock()
	var next time.Time
	requests := 0
	for _, r := range rows {
		if !s.connected {
			return 0
		}
		if r.State != "running" {
			continue
		}
		e := s.starts[r.ID]
		if e == nil {
			e = new(startEntry)
			s.starts[r.ID] = e
		}
		if e.started > 0 && e.started >= r.Created && e.started <= now.Unix() {
			continue
		}
		e.started = 0
		due := e.next
		if !due.After(now) {
			if requests >= startBatch || budget.Err() != nil {
				return time.Second
			}
			requests++
			s.mu.Unlock()
			stamp, status := readStart(budget, socket, r.ID, proxy)
			s.mu.Lock()
			if s.starts[r.ID] != e {
				return time.Second
			}
			if stamp > 0 && stamp >= r.Created {
				*e = startEntry{started: stamp}
				continue
			}
			e.delay = min(5*time.Minute, max(15*time.Second, 2*e.delay))
			e.next = now.Add(e.delay)
			due = e.next
			if status == http.StatusForbidden || status == http.StatusUnauthorized {
				// Old proxy or denied endpoint. Avoid probing every ID.
				s.blocked = now.Add(5 * time.Minute)
				s.starts = nil
				return time.Until(s.blocked)
			}
		}
		if next.IsZero() || due.Before(next) {
			next = due
		}
	}
	if next.IsZero() {
		return 0
	}
	return max(time.Second, time.Until(next))
}

// VisitStarts never publishes an unverified timestamp. The sampler already
// owns the current list. A retry needs only the newly completed entries.
func (s *Signals) VisitStarts(rows []Container, apply func(int, int64)) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.connected || time.Now().Before(s.blocked) {
		return false
	}
	for i, r := range rows {
		if e := s.starts[r.ID]; r.State == "running" && e != nil && e.started > 0 && e.started >= r.Created && e.started != r.Started {
			apply(i, e.started)
		}
	}
	return true
}
