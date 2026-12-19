package monitor

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestDiskProbeDoesNotBlockReportsOrAccumulate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		old := diskStateProbe
		defer func() { diskStateProbe = old }()
		calls := 0
		release := make(chan struct{})
		defer close(release)
		diskStateProbe = func(context.Context) (uint64, error) {
			calls++
			select {
			case <-release:
			case <-time.After(time.Minute):
			}
			return 99, nil
		}
		start := time.Now()
		for range 3 {
			if got := getDiskUsed(nil); got != 0 {
				t.Errorf("blocked disk returned %d", got)
			}
		}
		synctest.Wait()
		if calls != 1 || time.Since(start) > 5*time.Second {
			t.Errorf("calls=%d elapsed=%v", calls, time.Since(start))
		}
	})
}
func TestGPUProbeRecoversAfterBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		saved := captureMonitorTestState()
		defer saved.restore()
		oldRetry := gpuStateRetryAt
		defer func() { gpuStateRetryAt = oldRetry }()
		statDataFetchAttempts[GPU] = 0
		calls := 0
		probe := func(context.Context) (int, error) {
			calls++
			if calls <= maxDeviceDataFetchAttempts {
				return 0, errors.New("temporarily unavailable")
			}
			return 42, nil
		}
		for range maxDeviceDataFetchAttempts + 1 {
			if tryStat(context.Background(), GPU, probe) != 0 {
				t.Fatal("backoff was skipped")
			}
		}
		time.Sleep(2 * time.Minute)
		if tryStat(context.Background(), GPU, probe) != 42 {
			t.Fatal("GPU monitoring did not recover")
		}
	})
}
