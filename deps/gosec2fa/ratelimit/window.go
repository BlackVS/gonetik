package ratelimit

import (
	"sync"
	"time"
)

// Window allows at most burst failures per key within a sliding window:
// gonetik's per-IP limiter. It never locks outright — once the window
// rolls over, attempts flow again — so it pairs well with keying by IP,
// where a hard lock would let an attacker deny service to a whole NAT.
type Window struct {
	// Now is the clock, injectable for tests; nil means time.Now.
	Now func() time.Time

	window time.Duration
	burst  int
	mu     sync.Mutex
	fails  map[string]*windowFails
	// lastSweep amortizes the stale-entry sweep: at most one full pass per
	// window instead of one per key entering a new window (O(n) per Fail
	// under a many-IP attack).
	lastSweep time.Time
}

type windowFails struct {
	windowStart time.Time
	count       int
}

// NewWindow returns a Window limiter. The donor default is
// NewWindow(time.Minute, 10).
func NewWindow(window time.Duration, burst int) *Window {
	return &Window{window: window, burst: burst, fails: map[string]*windowFails{}}
}

func (w *Window) now() time.Time {
	if w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

func (w *Window) Allowed(key string) (time.Duration, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	f, ok := w.fails[key]
	now := w.now()
	if !ok || now.Sub(f.windowStart) > w.window {
		return 0, true
	}
	if f.count < w.burst {
		return 0, true
	}
	return f.windowStart.Add(w.window).Sub(now), false
}

func (w *Window) Fail(key string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := w.now()
	f, ok := w.fails[key]
	if !ok || now.Sub(f.windowStart) > w.window {
		// Opportunistic sweep so abandoned entries can't accumulate —
		// amortized to at most one pass per window.
		if now.Sub(w.lastSweep) >= w.window {
			for k, v := range w.fails {
				if now.Sub(v.windowStart) > w.window {
					delete(w.fails, k)
				}
			}
			w.lastSweep = now
		}
		f = &windowFails{windowStart: now}
		w.fails[key] = f
	}
	f.count++
	return f.count == w.burst
}

func (w *Window) OK(key string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.fails, key)
}
