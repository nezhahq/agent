package dockerdiscovery

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func startSocket(t *testing.T, h http.Handler) string {
	return serveSocket(t, h).Addr
}

func serveSocket(t *testing.T, h http.Handler) *http.Server {
	t.Helper()
	// t.TempDir includes the full subtest name, which can exceed macOS's socket path limit.
	dir, err := os.MkdirTemp("", "nz-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(dir) })
	path := filepath.Join(dir, "sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	s := &http.Server{Addr: path, Handler: h}
	go s.Serve(l)
	t.Cleanup(func() { s.Close() })
	return s
}

func startDoc(id string, stamp int64) string {
	return fmt.Sprintf(`{"Id":%q,"State":{"Running":true,"Status":"running","StartedAt":%q},"Config":{"Env":["PRIVATE"]},"Mounts":[{"Source":"PRIVATE"}]}`, id, time.Unix(stamp, 123456789).UTC().Format(time.RFC3339Nano))
}

func TestDockerStartValidation(t *testing.T) {
	id := strings.Repeat("a", 64)
	var data atomic.Value
	data.Store(startDoc(id, 200))
	raw := startSocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.RequestURI != "/containers/"+id+"/json" || r.Header.Get("Cookie") != "" {
			t.Error("forwarded request")
		}
		fmt.Fprint(w, data.Load())
	}))
	if v, _ := readStart(t.Context(), raw, id, false); v != 200 {
		t.Fatal(v)
	}
	doc := startDoc(id, 200)
	for _, bad := range []string{startDoc(strings.Repeat("b", 64), 200), startDoc(id, 0), startDoc(id, time.Now().Unix()+1), doc + "{}", strings.Replace(doc, "running", "exited", 1), strings.Replace(doc, "true", "false", 1), strings.Replace(doc, "1970", "xxxx", 1), doc + strings.Repeat(" ", 1<<20)} {
		data.Store(bad)
		if v, _ := readStart(t.Context(), raw, id, false); v != 0 {
			t.Fatal("invalid inspect was accepted")
		}
	}
}

func TestDockerStartCache(t *testing.T) {
	var calls atomic.Int32
	var stamp atomic.Int64
	stamp.Store(200)
	socket := startSocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		fmt.Fprint(w, startDoc(strings.Split(r.URL.Path, "/")[2], stamp.Load()))
	}))
	id := strings.Repeat("a", 64)
	rows := []Container{{ID: id, Name: "web", State: "running", Created: 100}}
	var s Signals
	check := func(want int64, n int32) {
		t.Helper()
		s.Backfill(t.Context(), socket, false, rows)
		s.Apply(rows)
		if rows[0].Started != want || rows[0].Restarts != "" || rows[0].Crash || calls.Load() != n {
			t.Fatalf("got %+v calls %d", rows[0], calls.Load())
		}
	}
	check(0, 0)
	s.subscribed()
	check(200, 1)
	for range 10 {
		check(200, 1)
	}
	s.disconnected()
	stamp.Store(300)
	check(0, 1)
	s.subscribed()
	check(300, 2)
	rows[0].State = "exited"
	check(0, 2)
	rows[0].State = "running"
	stamp.Store(400)
	check(400, 3)
	rows[0].ID = strings.Repeat("b", 64)
	stamp.Store(500)
	check(500, 4)
	s.Backfill(t.Context(), socket, false, nil)
	stamp.Store(50)
	check(0, 5)
	check(0, 5)
	if len(s.starts) != 1 {
		t.Fatal("cache retained deleted IDs")
	}
}

func TestDockerStartEventPrecision(t *testing.T) {
	id := strings.Repeat("a", 64)
	var s Signals
	s.subscribed()
	rows := []Container{{ID: id, State: "running", Created: 100}}
	var calls atomic.Int32
	socket := startSocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			fmt.Fprint(w, startDoc(id, 199))
		} else {
			w.WriteHeader(403)
		}
	}))
	event := func(stamp int64) {
		s.observeAt([]byte(fmt.Sprintf(`{"Type":"container","Action":"start","Actor":{"ID":%q},"timeNano":%d}`, id, stamp*1e9)), time.Unix(stamp, 0))
	}
	event(200)
	for range 2 {
		s.Backfill(t.Context(), socket, false, rows)
		s.Apply(rows)
		if rows[0].Started != 199 || calls.Load() != 1 {
			t.Fatal(rows, calls.Load())
		}
	}
	event(300)
	s.Backfill(t.Context(), socket, false, rows)
	s.Apply(rows)
	if rows[0].Started != 300 || calls.Load() != 2 || rows[0].Restarts != "" {
		t.Fatal(rows, calls.Load())
	}
}

func TestDockerStartRace(t *testing.T) {
	id := strings.Repeat("a", 64)
	for _, action := range []string{"start", "stop", "disconnect", "invalid"} {
		t.Run(action, func(t *testing.T) {
			var s Signals
			s.subscribed()
			rows := []Container{{ID: id, State: "running"}}
			var want atomic.Int64
			socket := startSocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if action == "disconnect" {
					s.disconnected()
					s.subscribed()
				} else {
					name := id
					if action == "invalid" {
						name = "short"
					}
					event := action
					if event == "invalid" {
						event = "die"
					}
					now := time.Now()
					if action == "start" {
						want.Store(now.Unix())
					}
					s.observeAt([]byte(fmt.Sprintf(`{"Type":"container","Action":%q,"Actor":{"ID":%q},"timeNano":%d}`, event, name, now.UnixNano())), now)
				}
				fmt.Fprint(w, startDoc(id, 99))
			}))
			s.Backfill(t.Context(), socket, false, rows)
			s.Apply(rows)
			if rows[0].Started != want.Load() {
				t.Fatal(rows)
			}
		})
	}
}

func TestDockerStartLimits(t *testing.T) {
	var s Signals
	s.subscribed()
	var requests atomic.Int32
	var code atomic.Int32
	code.Store(200)
	socket := startSocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if code.Load() == 0 {
			<-r.Context().Done()
			return
		}
		w.WriteHeader(int(code.Load()))
		fmt.Fprint(w, "123")
	}))
	rows := make([]Container, 65)
	for i := range rows {
		rows[i] = Container{ID: fmt.Sprintf("%064x", i), State: "running"}
	}
	for i, n := range []int32{32, 64, 65, 65} {
		delay := s.Backfill(t.Context(), socket, true, rows)
		if requests.Load() != n || (delay > 0) != (i < 2) {
			t.Fatal(i, requests.Load(), delay)
		}
	}
	delete(s.starts, rows[0].ID)
	code.Store(403)
	for range 2 {
		if d := s.Backfill(t.Context(), socket, true, rows); d < 4*time.Minute || requests.Load() != 66 {
			t.Fatal(requests.Load(), d)
		}
	}
	if len(s.starts) != 0 {
		t.Fatal("retained denied timestamps")
	}
	s.Invalidate()
	if s.starts != nil {
		t.Fatal("invalidation")
	}
	s = Signals{}
	s.subscribed()
	code.Store(0)
	start := time.Now()
	s.Backfill(context.Background(), socket, true, rows)
	if time.Since(start) > time.Second || requests.Load() > 68 {
		t.Fatal("unbounded reads")
	}
}

func TestParkedEvents(t *testing.T) {
	var s Signals
	s.subscribed()
	id := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	s.starts = map[string]*startEntry{id: {started: 1}}
	s.byID = map[string]signalState{id: {crash: true}}
	stopped := false
	if !s.Park(func() { stopped = true }) || s.byID != nil {
		t.Fatal("alert leak")
	}
	s.observeAt([]byte(`{"Type":"container","Action":"start","Actor":{"ID":"`+id+`"}}`), time.Now())
	if !s.Resume() || len(s.starts) != 0 || stopped {
		t.Fatal("offline restart")
	}
	s.Park(func() { stopped = true })
	s.disconnected()
	s.subscribed()
	if !stopped || s.Resume() {
		t.Fatal("lost continuity")
	}
}
