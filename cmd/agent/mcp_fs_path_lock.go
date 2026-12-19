package main

import (
	"context"
	"hash/maphash"
	"runtime"
	"strings"
	"sync"
	"time"
)

// fsPathLockStripes is the fixed number of mutexes the locker holds. Paths
// hash into a stripe, so memory stays constant regardless of how many unique
// paths a remote caller touches.
const fsPathLockStripes = 1024

// fsPathLocker serialises in-process MCP writers that target the same
// agent-side path. The if_match_sha256 precondition is a classic
// check-then-act: without this lock two MCP callers can both hash the
// old file, both pass the precondition, and the second rename silently
// overwrites the first writer's update.
//
// Striping (rather than a per-path entry) bounds memory: an attacker can no
// longer grow an unbounded map by locking endless unique paths. Distinct
// paths that hash to the same stripe serialise — acceptable, since the lock
// is only held across a short check-then-rename window. The lock does NOT
// defend against non-MCP writers; callers must layer a platform-level file
// lock for that, documented at the fs.write / fs.transfer upload sites.
type fsPathLocker struct {
	seed                    maphash.Seed
	stripes                 [fsPathLockStripes]sync.Mutex
	beforeStripeLockForTest func(*sync.Mutex)
	afterStripeLockForTest  func()
}

func newFsPathLocker() *fsPathLocker {
	return &fsPathLocker{seed: maphash.MakeSeed()}
}

// normalizeLockKey folds case on case-insensitive filesystems so the same
// file reached through case-variant paths maps to one stripe. Windows and
// the default macOS volume are case-insensitive; POSIX is case-sensitive,
// where distinct case is a distinct file and must keep a distinct key.
func normalizeLockKey(path string) string {
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.ToLower(path)
	}
	return path
}

func (l *fsPathLocker) stripe(path string) *sync.Mutex {
	// A per-locker random seed avoids predictable contention between unrelated names.
	return &l.stripes[maphash.String(l.seed, normalizeLockKey(path))%fsPathLockStripes]
}

// lock acquires the path's stripe mutex and returns an unlock function. The
// returned closure is idempotent — calling it twice is safe — so callers can
// `defer unlock()` after early-return branches.
func (l *fsPathLocker) lock(path string) func() {
	pm := l.stripe(path)
	// The test seam stops only at this production stripe-mutex acquisition.
	if l.beforeStripeLockForTest != nil {
		l.beforeStripeLockForTest(pm)
	}
	pm.Lock()
	if l.afterStripeLockForTest != nil {
		l.afterStripeLockForTest()
	}
	var once sync.Once
	return func() {
		once.Do(func() { pm.Unlock() })
	}
}

// A hung filesystem can pin a stripe. Wait without spawning another
// uninterruptible waiter and never retain an upload past its deadline.
func (l *fsPathLocker) lockForMutation(ctx context.Context, key string) (func(), error) {
	pm := l.stripe(key)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if pm.TryLock() {
		return pm.Unlock, nil
	}
	wait, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	retry := time.NewTicker(5 * time.Millisecond)
	defer retry.Stop()
	for {
		select {
		case <-wait.Done():
			return nil, wait.Err()
		case <-retry.C:
			if pm.TryLock() {
				return pm.Unlock, nil
			}
		}
	}
}

// size reports the fixed stripe count; the locker never grows beyond it.
func (l *fsPathLocker) size() int {
	return len(l.stripes)
}

func lockKeyForTest(path string) string {
	return normalizeLockKey(path)
}

var fsPathMu = newFsPathLocker()
