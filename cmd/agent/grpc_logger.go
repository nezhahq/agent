package main

import (
	"io"
	"sync"
	"time"
)

// A peer controls the size and frequency of some transport diagnostics.
// Keep stderr useful without letting repeated messages fill the service log.
type grpcLogBudget struct {
	mu        sync.Mutex
	out       io.Writer
	start     time.Time
	remaining int
}

func (w *grpcLogBudget) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.start.IsZero() || time.Since(w.start) >= time.Minute {
		w.start = time.Now()
		w.remaining = 64 << 10
	}
	n := min(w.remaining, len(p), 4096)
	if n == 0 {
		return len(p), nil
	}
	w.remaining -= n
	if n < len(p) {
		if _, err := w.out.Write(append(p[:n-1:n-1], '\n')); err != nil {
			return 0, err
		}
	} else if _, err := w.out.Write(p); err != nil {
		return 0, err
	}
	return len(p), nil
}
