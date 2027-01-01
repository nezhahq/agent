package dockerdiscovery

import (
	"encoding/json"
	"strconv"
	"strings"
	"sync"
	"time"
)

type signalEvent struct {
	Type, Action string
	Actor        struct {
		ID         string `json:"ID,omitempty"`
		Attributes *struct {
			Exit   string `json:"exitCode,omitempty"`
			Signal string `json:"signal,omitempty"`
		} `json:"Attributes,omitempty"`
	}
	TimeNano int64 `json:"timeNano,omitempty"`
}
type signalState struct {
	crash, died, manual, oom bool
	restarts                 string
	started                  int64
	last                     int64
	seq                      uint64
}
type Signals struct {
	mu         sync.Mutex
	seq        uint64
	generation uint64
	overflow   bool
	byID       map[string]signalState
	connected  bool
	parked     func()
	starts     map[string]*startEntry
	blocked    time.Time
}

func (s *Signals) observe(line []byte) {
	s.observeAt(line, time.Now())
}

func (s *Signals) observeAt(line []byte, now time.Time) {
	var e signalEvent
	if err := json.Unmarshal(line, &e); err != nil {
		s.Invalidate()
		return
	}
	if e.Type != "container" {
		return
	}
	s.record(e, now)
}

func (s *Signals) record(e signalEvent, now time.Time) {
	id := e.Actor.ID
	s.mu.Lock()
	defer s.mu.Unlock()
	switch e.Action {
	case "start", "restart", "create", "stop", "kill", "die", "destroy", "oom":
	default:
		return
	}
	// Never carry evidence through an ambiguous lifecycle event.
	if !validID(id) {
		s.invalidate()
		return
	}
	if e.Action != "oom" {
		delete(s.starts, id)
	}
	if s.parked != nil {
		return
	}
	if age := now.Sub(time.Unix(0, e.TimeNano)); e.TimeNano <= 0 || age < -time.Second || age > 30*time.Second {
		s.invalidate()
		return
	}
	if s.byID == nil {
		s.byID = map[string]signalState{}
	}
	v, ok := s.byID[id]
	if !ok && len(s.byID) >= 512 {
		s.overflow = true
		return
	}
	if e.TimeNano <= v.last {
		return
	}
	switch e.Action {
	case "start":
		// Automatic restarts normally have no explicit restart event.
		if v.died && !v.manual && e.TimeNano-v.last <= int64(90*time.Second) {
			times := strings.Fields(v.restarts)
			times = append(times, strconv.FormatInt(e.TimeNano/1e9, 10))
			v.restarts = strings.Join(times[max(0, len(times)-16):], " ")
		}
		v.crash, v.manual, v.died, v.oom = false, false, false, false
		v.started = e.TimeNano / 1e9
	case "restart":
		// Docker may emit restart just after start. It is not itself a start.
		if v.started == 0 || e.TimeNano/1e9-v.started > 5 {
			v.started = 0
		}
	case "oom":
		v.oom = true
		v.manual = false
	case "die":
		v.manual = v.manual && !v.oom && e.TimeNano-v.last <= int64(30*time.Second)
		v.started = 0
		v.died = true
		code := 0
		if e.Actor.Attributes != nil {
			code, _ = strconv.Atoi(e.Actor.Attributes.Exit)
		}
		// Do not infer intent from a signal exit, especially SIGTERM or SIGKILL.
		v.crash = !v.manual && (v.oom || code > 0 && code < 128)
	case "kill":
		// A signal such as SIGHUP may only reload configuration. Only a
		// nearby die can confirm termination, and OOM takes precedence.
		if a := e.Actor.Attributes; a != nil {
			switch a.Signal {
			case "", "9", "15", "KILL", "TERM", "SIGKILL", "SIGTERM":
			default:
				return
			}
		}
		v.manual = !v.oom
	case "stop":
		v.started = 0
		if !v.oom {
			v.manual = true
			v.crash = false
		}
	case "create":
		v = signalState{}
	case "destroy":
		delete(s.byID, id)
		return
	}
	v.last = e.TimeNano
	s.seq++
	v.seq = s.seq
	s.byID[id] = v
}

// Park discards stream-scoped alert evidence. Lifecycle events keep
// invalidating timing entries, but no new observations accumulate offline.
func (s *Signals) Park(stop func()) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.connected {
		return false
	}
	s.byID = nil
	s.parked = stop
	return true
}
func (s *Signals) Resume() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.parked == nil || !s.connected {
		return false
	}
	s.parked = nil
	return true
}
func (s *Signals) subscribed() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.connected = true
}

// A failed inventory is not evidence that the old source is still trusted.
func (s *Signals) Invalidate() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.invalidate()
}
func (s *Signals) invalidate() {
	s.byID, s.starts, s.overflow = nil, nil, false
	s.generation++
}

// Evidence changes whenever a report can no longer extend the previous
// observation window, including a disconnect while List is in flight.
func (s *Signals) Evidence() (uint64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.generation, s.connected
}
func (s *Signals) disconnected() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.parked != nil {
		s.parked()
		s.parked = nil
	}
	if s.connected || len(s.byID) > 0 || len(s.starts) > 0 {
		s.invalidate()
	}
	s.connected = false
}
func (s *Signals) Sequence() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seq
}

// A scan can only retire observations that already existed before List.
// A newer lifecycle event has also queued a fresh scan.
func (s *Signals) ApplySince(rows []Container, cutoff uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.overflow {
		s.invalidate()
		return false
	}
	if len(s.byID) == 0 && len(s.starts) == 0 {
		for i := range rows {
			rows[i].Started = 0
			rows[i].Crash = false
			rows[i].Restarts = ""
		}
		return true
	}
	alive := make(map[string]bool, len(rows))
	for i, r := range rows {
		alive[r.ID] = true
		v := s.byID[r.ID]
		rows[i].Started = 0
		rows[i].Crash = v.crash && (r.State == "exited" || r.State == "dead")
		rows[i].Restarts = v.restarts
		if r.State == "running" && v.started > 0 && v.started >= r.Created && v.started <= time.Now().Unix() {
			rows[i].Started = v.started
		} else if v.started != 0 && v.seq <= cutoff {
			v.started = 0
			s.byID[r.ID] = v
		}
		// Docker emits start after the process actually started. Prefer its
		// verified timestamp; the event remains useful on older proxies.
		if e := s.starts[r.ID]; r.State == "running" && e != nil && e.started > 0 && e.started >= r.Created {
			rows[i].Started = e.started
		}
	}
	for id, v := range s.byID {
		if !alive[id] && v.seq <= cutoff {
			delete(s.byID, id)
		}
	}
	return true
}
