package dockerdiscovery

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestDockerMalformedEventRevokesStart(t *testing.T) {
	id := strings.Repeat("a", 64)
	stream := make(chan struct{})
	socket := startSocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/events" {
			fmt.Fprint(w, startDoc(id, 300))
			return
		}
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		select {
		case <-stream:
			fmt.Fprintf(w, "{\"Type\":\"container\",\"Action\":\"start\",\"Actor\":{\"ID\":%q},\"timeNano\":\"invalid\"}\n", id)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		case <-r.Context().Done():
		}
	}))
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var s Signals
	mode := make(chan bool, 2)
	done := make(chan struct{})
	go func() {
		defer close(done)
		Watch(ctx, socket, mode, make(chan struct{}, 1), &s)
	}()
	expect := func(want bool) {
		t.Helper()
		select {
		case up := <-mode:
			if up != want {
				t.Fatal("mode", up)
			}
		case <-ctx.Done():
			t.Fatal("stream did not invalidate")
		}
	}
	expect(true)
	s.mu.Lock()
	s.starts = map[string]*startEntry{id: {started: 200}}
	s.mu.Unlock()
	close(stream)
	expect(false)
	cancel()
	<-done
	rows := []Container{{ID: id, State: "running", Created: 100, Started: 200}}
	s.Apply(rows)
	if rows[0].Started != 0 {
		t.Fatal("kept stale start")
	}
	s.subscribed()
	s.Backfill(t.Context(), socket, false, rows)
	s.Apply(rows)
	if rows[0].Started != 300 {
		t.Fatal("did not recover", rows)
	}
}
