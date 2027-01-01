package dockerdiscovery

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func (s *Signals) observeAt(line []byte, now time.Time) {
	var e signalEvent
	if changed, err := parseEvent(line, &e); err != nil {
		s.Invalidate()
	} else if changed {
		s.record(e, now)
	}
}

func TestDockerSignals(t *testing.T) {
	var s Signals
	id := strings.Repeat("a", 64)
	rows := []Container{{ID: id, State: "exited"}}
	send := func(action string, n int) {
		s.observeAt([]byte(fmt.Sprintf(`{"Type":"container","Actor":{"ID":"%s"},"Action":"%s","timeNano":%d}`, id, action, n)), time.Unix(0, int64(n)))
		s.Apply(rows)
	}
	send("start", 1000000000)
	if rows[0].Started != 0 {
		t.Fatal("stopped container")
	}
	rows[0].State = "running"
	send("start", 2000000000)
	if rows[0].Started != 2 {
		t.Fatal("missing event")
	}
	s.disconnected()
	if len(s.byID) != 0 {
		t.Fatal("stale start after disconnect")
	}
}
