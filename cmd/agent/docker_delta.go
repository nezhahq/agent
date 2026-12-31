package main

import (
	"context"
	"encoding/json"
	"os"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/nezhahq/agent/pkg/dockerdiscovery"
	pb "github.com/nezhahq/agent/proto"
)

type dockerSession struct {
	resumed, engineDown bool
	refill              func(*dockerSender) (dockerFrame, bool)
	startRetry          time.Duration
	ops                 chan string
	resync              chan struct{}
	pulse               atomic.Pointer[dockerPulse]
}
type dockerPulse struct {
	seq     uint64
	checked time.Time
	polling bool
}

// Reuse the existing task keepalive. Send an elapsed duration instead of
// assuming the dashboard and agent clocks are synchronized.
func (d *dockerSession) heartbeat(now time.Time) string {
	p := d.pulse.Load()
	if p == nil {
		return ""
	}
	mode := "e"
	if p.polling {
		mode = "p"
	}
	return strconv.FormatUint(p.seq, 10) + ":" + strconv.FormatInt(max(0, int64(now.Sub(p.checked)/time.Second)), 10) + ":" + mode
}

type dockerEdit struct {
	Started *int64 `json:"t,omitempty"`
	Name    string `json:"n"`
	State   string `json:"s"`
	Health  string `json:"h,omitempty"`
}
type dockerFrame struct {
	Epoch   uint64                       `json:"e,omitempty"`
	Sampled int64                        `json:"l,omitempty"`
	Edit    map[string]dockerEdit        `json:"j,omitempty"`
	Full    *[]dockerdiscovery.Container `json:"f,omitempty"`
	Upsert  []dockerdiscovery.Container  `json:"u,omitempty"`
	Remove  []string                     `json:"d,omitempty"`
}

type dockerSender struct {
	epoch, seq uint64
	last       []dockerdiscovery.Container
	fullAt     time.Time
	failed     bool
}

func (s *dockerSender) change(frame *dockerFrame, prev, r dockerdiscovery.Container) {
	edit := dockerEdit{Name: r.Name, State: r.State, Health: r.Health}
	prev.Name, prev.State, prev.Health = r.Name, r.State, r.Health
	if prev.Started != r.Started {
		stamp := r.Started
		edit.Started = &stamp
		prev.Started = stamp
	}
	if prev == r {
		if frame.Edit == nil {
			frame.Edit = make(map[string]dockerEdit)
		}
		frame.Edit[r.ID] = edit
		return
	}
	frame.Upsert = append(frame.Upsert, r)
}

func (s *dockerSender) sample(rows []dockerdiscovery.Container, now time.Time, force bool) *pb.TaskResult {
	frame := dockerFrame{}
	if rows != nil {
		// Cap network metadata before comparing, so a stable overflow does not
		// generate a stream of identical replacement frames.
		budget := 256 << 10
		for i, r := range rows {
			if len(r.Ports) > budget && len(r.Ports) > 2 {
				rows[i].Ports = `"limit"`
			} else {
				budget -= len(r.Ports)
			}
		}
		if s.last == nil || force || now.Sub(s.fullAt) >= time.Hour {
			frame.Full = &rows
		} else {
			byID := make(map[string]int, len(s.last))
			for i, r := range s.last {
				byID[r.ID] = i
			}
			for _, r := range rows {
				if i, found := byID[r.ID]; !found {
					frame.Upsert = append(frame.Upsert, r)
				} else if prev := s.last[i]; prev != r {
					s.change(&frame, prev, r)
				}
				delete(byID, r.ID)
			}
			for id := range byID {
				frame.Remove = append(frame.Remove, id)
			}
			if len(frame.Remove)+len(frame.Upsert)+len(frame.Edit) == 0 && !s.failed {
				return nil
			}
		}
	}
	return s.encode(frame, rows, now)
}
func (s *dockerSender) encode(frame dockerFrame, rows []dockerdiscovery.Container, now time.Time) *pb.TaskResult {
	var data []byte
	if rows != nil {
		// Include a clock reference only in reports carrying start times or event evidence.
		for _, row := range rows {
			if row.Started != 0 || row.Restarts != "" || row.Crash {
				frame.Sampled = now.Unix()
				if frame.Full == nil && len(frame.Remove)+len(frame.Upsert)+len(frame.Edit) == 0 {
					frame.Full = &rows
				}
				break
			}
		}
		if frame.Full != nil {
			frame.Epoch = s.epoch
		}
		data, _ = json.Marshal(frame)
		if len(data) > 512<<10 {
			frame = dockerFrame{Full: &rows, Sampled: frame.Sampled, Epoch: s.epoch}
			data, _ = json.Marshal(frame)
		}
	}
	if len(data) == 0 || len(data) > 512<<10 {
		if s.failed {
			return nil
		}
		s.failed = true
		s.seq++
		return &pb.TaskResult{Type: dockerReportV2, Id: s.seq}
	}
	if frame.Full != nil {
		s.fullAt = now
	}
	s.seq++

	s.last = rows
	s.failed = false
	return &pb.TaskResult{Type: dockerReportV2, Id: s.seq, Successful: true, Data: string(data)}
}

func (d *dockerSession) run(tasks *requestTaskSession, w *dockerWatch) {
	ctx := tasks.Context()
	signals, socket := w.signals, w.socket
	_, proxy := os.LookupEnv("NDM_DOCKER_PROXY")
	d.refill = func(s *dockerSender) (dockerFrame, bool) {
		d.startRetry = signals.Backfill(ctx, socket, proxy, s.last)
		var f dockerFrame
		ok := signals.VisitStarts(s.last, func(i int, stamp int64) {
			prev := s.last[i]
			s.last[i].Started = stamp
			s.change(&f, prev, s.last[i])
		})
		return f, ok
	}
	d.loop(ctx, w.mode, w.dirty, func() []dockerdiscovery.Container {
		rows, err := dockerdiscovery.List(ctx, socket)
		d.engineDown = dockerdiscovery.EngineDown(err, proxy)
		if err != nil && ctx.Err() == nil {
			signals.Invalidate()
		}
		if rows != nil {
			d.startRetry = signals.Backfill(ctx, socket, proxy, rows)
			signals.Apply(rows)
		}
		return rows
	}, tasks.Send)
}

// One reconciliation loop owns the baseline. Events only move the next
// check earlier; a continuous burst cannot postpone it. Failed reads never
// become removals, and subscriptions are restored independently.
func (d *dockerSession) loop(ctx context.Context, mode <-chan bool, dirty <-chan struct{}, read func() []dockerdiscovery.Container, send func(*pb.TaskResult) error) {
	var state dockerSender
	var force, down bool
	active := d.resumed
	if !active {
		select {
		case active = <-mode:
		case <-ctx.Done():
			return
		}
	}
	if active {
		state.epoch = 1
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	var due, last, checked, nextList time.Time
	retry := time.Second * 2
	schedule := func(delay time.Duration) {
		when := time.Now().Add(delay)
		if minNext := last.Add(time.Second); when.Before(minNext) {
			when = minNext
		}
		if due.IsZero() || when.Before(due) {
			due = when
			timer.Reset(time.Until(due))
		}
	}
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case up := <-mode:
			nextList = time.Time{}
			active = up
			state.epoch = 0
			if up {
				state.epoch = state.seq + 1
				force = true
			}
			if !state.failed {
				schedule(0)
			}
		case <-d.resync:
			force = true
			if !state.failed {
				schedule(0)
			}
		case <-dirty:
			nextList = time.Time{}
			if !state.failed {
				schedule(750 * time.Millisecond)
			}
		case <-timer.C:
			due = time.Time{}
			var result *pb.TaskResult
			now := time.Now()
			// A budget retry is not a new inventory check. Reuse the sender's
			// only baseline, never move the reconciliation or freshness deadline.
			refill := active && d.refill != nil && !state.failed && !force && now.Before(nextList) && now.Sub(state.fullAt) < time.Hour && len(mode)+len(dirty) == 0
			if refill {
				frame, ok := d.refill(&state)
				refill = ok && len(mode)+len(dirty) == 0
				if !refill {
					// A concurrent invalidation can revoke an in-place edit.
					force = len(frame.Edit)+len(frame.Upsert) > 0
				} else if len(frame.Edit)+len(frame.Upsert) > 0 {
					result = state.encode(frame, state.last, time.Now())
					if state.failed {
						force = true
					}
				}
			}
			if !refill {
				rows := read()
				checked = time.Now()
				if down != d.engineDown && rows == nil {
					state.failed = false
				}
				result = state.sample(rows, checked, force)
				nextList = checked.Add(5 * time.Minute)
				if !active {
					nextList = checked.Add(30 * time.Second)
				}
			}
			last = time.Now()
			if ctx.Err() != nil {
				return
			}
			down = d.engineDown
			if result != nil && !result.Successful && down {
				result.Data = "engine"
			}
			if result != nil && send(result) != nil {
				return
			}
			d.pulse.Store(&dockerPulse{state.seq, checked, !active})
			if state.failed {
				schedule(retry)
				retry = min(2*retry, time.Minute)
				continue
			}
			retry = 2 * time.Second
			force = false
			interval := time.Until(nextList)
			if d.startRetry > 0 {
				interval = min(interval, d.startRetry)
			}
			schedule(min(interval, time.Until(state.fullAt.Add(time.Hour))))
		}
	}
}
