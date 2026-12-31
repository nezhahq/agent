package dockerdiscovery

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestDockerObservedTimes(t *testing.T) {
	id := strings.Repeat("a", 64)
	rows, err := decode(strings.NewReader(fmt.Sprintf(`[{"Id":"%s","Names":["/one"],"Image":"example","State":"running","Created":1700000000,"Status":"Up 12 hours"}]`, id)))
	if err != nil || rows[0].Created != 1700000000 || rows[0].Started != 0 {
		t.Fatal(rows, err)
	}
	var s Signals
	event := func(action string, n int64) {
		s.observeAt([]byte(fmt.Sprintf(`{"Type":"container","Action":"%s","Actor":{"ID":"%s"},"timeNano":%d}`, action, id, n*1e9)), time.Unix(n, 0))
		s.Apply(rows)
	}
	event("start", 1700000040)
	event("start", 1700000020)
	if rows[0].Started != 1700000040 {
		t.Fatal(rows)
	}
	event("die", 1700000050)
	if rows[0].Started != 0 {
		t.Fatal(rows)
	}
	event("start", 1700000060)
	if rows[0].Started != 1700000060 {
		t.Fatal(rows)
	}
	s.disconnected()
	s.Apply(rows)
	if rows[0].Started != 0 {
		t.Fatal(rows)
	}
}

func TestDockerClockAndRestart(t *testing.T) {
	var s Signals
	id := strings.Repeat("a", 64)
	rows := []Container{{ID: id, State: "running", Created: 100}}
	event := func(action string, stamp, now, want int64) {
		s.observeAt([]byte(fmt.Sprintf(`{"Type":"container","Action":"%s","Actor":{"ID":"%s"},"timeNano":%d}`, action, id, stamp*1e9)), time.Unix(now, 0))
		s.Apply(rows)
		if rows[0].Started != want {
			t.Fatalf("%s at %d: got %d want %d", action, stamp, rows[0].Started, want)
		}
	}
	event("start", 120, 120, 120)
	event("restart", 121, 121, 120)
	event("restart", 180, 180, 0)
	event("start", 300, 200, 0)
	event("start", 180, 220, 0)
	event("start", 222, 222, 222)
	event("die", 223, 223, 0)
	event("start", 221, 224, 0)
	event("start", 230, 230, 230)
	rows[0].State = "exited"
	s.Apply(rows)
	rows[0].State = "running"
	s.Apply(rows)
	if rows[0].Started != 0 {
		t.Fatal("stale start")
	}
}
