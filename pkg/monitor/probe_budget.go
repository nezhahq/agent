package monitor

import (
	"context"
	"errors"
	"sync/atomic"
	"time"
)

var diskHostBusy, diskStateBusy, connBusy, gpuHostBusy, gpuStateBusy, ipBusy atomic.Bool
var errProbeBusy = errors.New("previous probe has not exited")

// Some kernel and driver calls cannot be interrupted by cancelling a context.
// Abandon only the result, not the slot: a stuck device gets at most one worker.
func boundedProbe[T any](parent context.Context, busy *atomic.Bool, limit time.Duration, probe hostStateFunc[T]) (T, error) {
	var zero T
	if err := parent.Err(); err != nil {
		return zero, err
	}
	if !busy.CompareAndSwap(false, true) {
		return zero, errProbeBusy
	}
	ctx, cancel := context.WithTimeout(parent, limit)
	defer cancel()
	type observation struct {
		value T
		err   error
	}
	done := make(chan observation, 1)
	go func() { v, err := probe(ctx); busy.Store(false); done <- observation{v, err} }()
	select {
	case result := <-done:
		return result.value, result.err
	case <-ctx.Done():
		return zero, ctx.Err()
	}
}
