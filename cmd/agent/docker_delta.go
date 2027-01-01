package main

import (
	"context"
	"os"
	"sync/atomic"
	"time"

	"github.com/nezhahq/agent/pkg/dockerdiscovery"
	pb "github.com/nezhahq/agent/proto"
	"google.golang.org/protobuf/proto"
)

type dockerSession struct {
	resumed    bool
	failure    string
	evidence   func() (uint64, bool)
	refill     func(*dockerSender) (dockerFrame, bool)
	startRetry time.Duration
	ops        chan *pb.DockerCommand
	resync     chan struct{}
	pulse      atomic.Pointer[dockerPulse]
}
type dockerPulse struct {
	seq     uint64
	checked time.Time
	polling bool
}

// Reuse the existing task keepalive. Send an elapsed duration instead of
// assuming the dashboard and agent clocks are synchronized.
func (d *dockerSession) heartbeat(now time.Time) []byte {
	p := d.pulse.Load()
	if p == nil {
		return nil
	}
	data, _ := proto.Marshal(&pb.DockerHeartbeat{Sequence: p.seq, Age: uint32(max(0, now.Sub(p.checked)/time.Second)), Polling: p.polling})
	return data
}

type dockerFrame struct {
	Edit   []*pb.DockerEdit
	Full   *[]dockerdiscovery.Container
	Upsert []dockerdiscovery.Container
	Remove []string
}
type dockerSender struct {
	epoch, seq uint64
	last       []dockerdiscovery.Container
	fullAt     time.Time
	failure    string
}

func (s *dockerSender) change(frame *dockerFrame, prev, r dockerdiscovery.Container) {
	edit := &pb.DockerEdit{Id: r.ID, Name: r.Name, State: r.State, Health: r.Health}
	prev.Name, prev.State, prev.Health = r.Name, r.State, r.Health
	if prev.Started != r.Started {
		stamp := r.Started
		edit.Started = &stamp
		prev.Started = stamp
	}
	if prev == r {
		frame.Edit = append(frame.Edit, edit)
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
		if s.last == nil || s.failure != "" || force || now.Sub(s.fullAt) >= time.Hour {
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
			if len(frame.Remove)+len(frame.Upsert)+len(frame.Edit) == 0 {
				return nil
			}
		}
	}
	return s.encode(frame, rows, now, force)
}
func (s *dockerSender) encode(frame dockerFrame, rows []dockerdiscovery.Container, now time.Time, force bool) *pb.TaskResult {
	var data []byte
	if rows != nil {
		report := &pb.DockerReport{Sampled: now.Unix(), Edits: frame.Edit, Removed: frame.Remove}
		if frame.Full == nil {
			report.Rows = dockerdiscovery.ReportRows(frame.Upsert)
			data, _ = proto.Marshal(report)
		}
		if frame.Full != nil || len(data) > 512<<10 {
			frame.Full = &rows
			data, _ = proto.Marshal(&pb.DockerReport{Full: true, Rows: dockerdiscovery.ReportRows(rows), Epoch: s.epoch, Sampled: now.Unix()})
		}
	}
	if len(data) == 0 {
		return s.fail("unavailable", force)
	}
	if len(data) > 512<<10 {
		return s.fail("limit", force)
	}
	if frame.Full != nil {
		s.fullAt = now
	}
	s.seq++

	s.last = rows
	s.failure = ""
	return &pb.TaskResult{Type: dockerReportV2, Id: s.seq, Successful: true, Payload: data}
}

// Suppress only the failure actually sent, including encoding overflows.
func (s *dockerSender) fail(reason string, force bool) *pb.TaskResult {
	if reason == "" {
		reason = "unavailable"
	}
	if s.failure == reason && !force {
		return nil
	}
	s.failure = reason
	s.seq++
	if s.epoch != 0 {
		s.epoch = s.seq + 1
	}
	result := &pb.TaskResult{Type: dockerReportV2, Id: s.seq}
	if reason != "unavailable" {
		result.Payload, _ = proto.Marshal(&pb.DockerReport{Failure: reason})
	}
	return result
}

// An absent default socket is common on non-Docker hosts. Remember a
// successful connection for this Agent process, across Dashboard reconnects.
func (w *dockerWatch) failureReason(err error, proxy, explicit bool) string {
	if !proxy && !explicit && w.defaultSeen != nil && (err == nil || err == dockerdiscovery.ErrLimit) {
		*w.defaultSeen = true
	}
	if err == dockerdiscovery.ErrLimit {
		return "limit"
	}
	if dockerdiscovery.EngineDown(err, proxy) && (proxy || explicit || w.defaultSeen != nil && *w.defaultSeen) {
		return "engine"
	}
	return ""
}

func (d *dockerSession) run(tasks *requestTaskSession, w *dockerWatch) {
	ctx := tasks.Context()
	signals, socket := w.signals, w.socket
	_, proxy := os.LookupEnv("NDM_DOCKER_PROXY")
	_, explicit := directSocket()
	d.evidence = signals.Evidence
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
		cutoff := signals.Sequence()
		rows, err := dockerdiscovery.List(ctx, socket)
		d.failure = w.failureReason(err, proxy, explicit)
		if err != nil && ctx.Err() == nil {
			signals.Invalidate()
		}
		if rows != nil {
			d.startRetry = signals.Backfill(ctx, socket, proxy, rows)
			if !signals.ApplySince(rows, cutoff) {
				d.failure = "limit"
				return nil
			}
		}
		return rows
	}, tasks.Send)
}

// One reconciliation loop owns the baseline. Events only move the next
// check earlier; a continuous burst cannot postpone it. Failed reads never
// become removals, and subscriptions are restored independently.
func (d *dockerSession) loop(ctx context.Context, mode <-chan bool, dirty <-chan struct{}, read func() []dockerdiscovery.Container, send func(*pb.TaskResult) error) {
	var state dockerSender
	var force bool
	var generation uint64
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
			}
			if state.failure == "" {
				force = true
				schedule(0)
			}
		case <-d.resync:
			force = true
			schedule(0)
		case <-dirty:
			nextList = time.Time{}
			if state.failure == "" {
				schedule(750 * time.Millisecond)
			}
		case <-timer.C:
			due = time.Time{}
			var result *pb.TaskResult
			now := time.Now()
			// A budget retry is not a new inventory check. Reuse the sender's
			// only baseline, never move the reconciliation or freshness deadline.
			refill := active && d.refill != nil && state.failure == "" && !force && now.Before(nextList) && now.Sub(state.fullAt) < time.Hour && len(mode)+len(dirty) == 0
			if refill {
				frame, ok := d.refill(&state)
				refill = ok && len(mode)+len(dirty) == 0
				if d.evidence != nil {
					gen, up := d.evidence()
					refill = refill && gen == generation && up
				}
				if !refill {
					// A concurrent invalidation can revoke an in-place edit.
					force = len(frame.Edit)+len(frame.Upsert) > 0
				} else if len(frame.Edit)+len(frame.Upsert) > 0 {
					result = state.encode(frame, state.last, time.Now(), false)

				}
			}
			if !refill {
				var before uint64
				if d.evidence != nil {
					before, _ = d.evidence()
				}
				rows := read()
				checked = time.Now()
				if rows == nil {
					result = state.fail(d.failure, force)
				} else {
					if d.evidence != nil {
						gen, up := d.evidence()
						if gen != before {
							// Never carry rows read across an evidence reset into a fresh window.
							for i := range rows {
								rows[i].Crash = false
								rows[i].Restarts = ""
								rows[i].Started = 0
							}
						}
						if generation != gen || active != up {
							generation, active = gen, up
							state.epoch = 0
							if up {
								state.epoch = state.seq + 1
							}
							force = true
						}
					}
					result = state.sample(rows, checked, force)
				}
				nextList = checked.Add(5 * time.Minute)
				if !active {
					nextList = checked.Add(30 * time.Second)
				}
			}
			last = time.Now()
			if ctx.Err() != nil {
				return
			}
			force = false
			if result != nil && send(result) != nil {
				return
			}
			d.pulse.Store(&dockerPulse{state.seq, checked, !active})
			if state.failure != "" {
				schedule(retry)
				retry = min(2*retry, time.Minute)
				continue
			}
			retry = 2 * time.Second
			interval := time.Until(nextList)
			if d.startRetry > 0 {
				interval = min(interval, d.startRetry)
			}
			schedule(min(interval, time.Until(state.fullAt.Add(time.Hour))))
		}
	}
}
