package ratelimit

import (
	"sync"
	"time"
)

// Lockout locks a key hard after limit consecutive failures: meshwarden's
// per-user limiter. A 6-digit TOTP code with a ±1-step window is brute
// forceable without one. Key it by the factor under attack (the user), and
// mind the trade-off: a known username can be lockout-DoSed, which is why
// gonetik keys its Window by IP instead. A success clears the slate.
type Lockout struct {
	// Now is the clock, injectable for tests; nil means time.Now.
	Now func() time.Time

	limit int
	lock  time.Duration
	mu    sync.Mutex
	fails map[string]*lockoutFails
}

type lockoutFails struct {
	count       int
	last        time.Time
	lockedUntil time.Time
}

// NewLockout returns a Lockout limiter. The donor default is
// NewLockout(5, 5*time.Minute).
func NewLockout(limit int, lock time.Duration) *Lockout {
	return &Lockout{limit: limit, lock: lock, fails: map[string]*lockoutFails{}}
}

func (l *Lockout) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

func (l *Lockout) Allowed(key string) (time.Duration, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if f := l.fails[key]; f != nil {
		if wait := f.lockedUntil.Sub(l.now()); wait > 0 {
			return wait, false
		}
	}
	return 0, true
}

func (l *Lockout) Fail(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	// Opportunistic sweep so abandoned entries can't accumulate.
	for k, f := range l.fails {
		if now.Sub(f.last) > time.Hour && now.After(f.lockedUntil) {
			delete(l.fails, k)
		}
	}
	f := l.fails[key]
	if f == nil {
		f = &lockoutFails{}
		l.fails[key] = f
	}
	f.count++
	f.last = now
	if f.count >= l.limit {
		f.count = 0
		f.lockedUntil = now.Add(l.lock)
		return true
	}
	return false
}

func (l *Lockout) OK(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.fails, key)
}
