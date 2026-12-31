package dockerdiscovery

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func (s *Signals) Apply(rows []Container) { s.ApplySince(rows, s.Sequence()) }

func TestScanAndCrashOrdering(t *testing.T) {
	for _, before := range []bool{false, true} {
		var s Signals
		a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
		listed, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
		go func() {
			defer close(done)
			cutoff := s.Sequence()
			rows := []Container{{ID: a, State: "running"}}
			close(listed)
			<-release
			s.ApplySince(rows, cutoff)
		}()
		<-listed
		if before {
			close(release)
			<-done
		}
		for i, action := range []string{"create", "start", "die"} {
			now := time.Unix(100+int64(i), 0)
			s.observeAt([]byte(fmt.Sprintf(`{"Type":"container","Action":%q,"Actor":{"ID":%q,"Attributes":{"exitCode":"1"}},"timeNano":%d}`, action, b, now.UnixNano())), now)
		}
		if !before {
			close(release)
			<-done
		}
		rows := []Container{{ID: b, State: "exited"}}
		s.Apply(rows)
		if !rows[0].Crash {
			t.Fatalf("scan applied before crash=%t: lost exit", before)
		}
		s.Apply(nil)
		if len(s.byID) != 0 {
			t.Fatal("subsequent scan did not retire the event")
		}
	}
}

func TestAlertEvidence(t *testing.T) {
	id := strings.Repeat("a", 64)
	rows := []Container{{ID: id, State: "exited"}}
	var s Signals
	now := time.Unix(1000, 0)
	event := func(action string, code int) {
		now = now.Add(time.Second)
		line := fmt.Sprintf(`{"Type":"container","Action":"%s","Actor":{"ID":"%s","Attributes":{"exitCode":"%d","secret":"bad"}},"timeNano":%d}`, action, id, code, now.UnixNano())
		s.observeAt([]byte(line), now)
		s.Apply(rows)
	}
	event("die", 0)
	if rows[0].Crash {
		t.Fatal("normal")
	}
	event("stop", 0)
	event("start", 0)
	event("kill", 0)
	event("die", 1)
	if rows[0].Crash {
		t.Fatal("manual")
	}
	event("start", 0)
	if rows[0].Restarts != "" {
		t.Fatal("manual restart")
	}
	for range 3 {
		event("die", 1)
		if !rows[0].Crash {
			t.Fatal("exit")
		}
		event("start", 0)
	}
	if len(strings.Fields(rows[0].Restarts)) != 3 {
		t.Fatal("automatic restart")
	}
	event("die", 1)
	now = now.Add(2 * time.Minute)
	event("start", 0)
	if len(strings.Fields(rows[0].Restarts)) != 3 {
		t.Fatal("late manual start")
	}
	event("oom", 0)
	event("die", 137)
	if !rows[0].Crash {
		t.Fatal("oom")
	}
	s.disconnected()
	s.Apply(rows)
	if rows[0].Crash || rows[0].Restarts != "" {
		t.Fatal("disconnected")
	}
	if EngineDown(errSocket, true) || EngineDown(errUnavailable, false) || !EngineDown(ErrEngine, true) || !EngineDown(errSocket, false) {
		t.Fatal("engine evidence")
	}
}
