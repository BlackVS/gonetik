// Package intents is a one-shot pending-state store: the first request mints
// an opaque one-time token bound to a payload; a later request consumes it
// exactly once within the TTL. The auth flow uses it for pending logins and
// WebAuthn ceremonies, so half-finished state is handle-based and in-memory —
// never a cookie, never persisted, no authority if abandoned.
package intents

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"
)

// DefaultTTL bounds how long a minted intent stays redeemable when the
// caller does not choose one.
const DefaultTTL = 10 * time.Minute

// Store holds pending intents of one payload type.
type Store[T any] struct {
	ttl     time.Duration
	now     func() time.Time
	mu      sync.Mutex
	pending map[string]entry[T]
}

type entry[T any] struct {
	payload T
	expires time.Time
}

// NewStore returns an empty intent store; ttl <= 0 means DefaultTTL.
func NewStore[T any](ttl time.Duration) *Store[T] {
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	return &Store[T]{ttl: ttl, now: time.Now, pending: map[string]entry[T]{}}
}

// SetNow injects a clock for tests. Not safe to call concurrently with use.
func (s *Store[T]) SetNow(now func() time.Time) { s.now = now }

// Mint stages payload and returns its token, sweeping expired entries first
// so the map stays bounded under sustained use.
func (s *Store[T]) Mint(payload T) string {
	tok := make([]byte, 16)
	_, _ = rand.Read(tok)
	id := hex.EncodeToString(tok)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for k, e := range s.pending {
		if now.After(e.expires) {
			delete(s.pending, k)
		}
	}
	s.pending[id] = entry[T]{payload: payload, expires: now.Add(s.ttl)}
	return id
}

// Consume redeems a token exactly once; ok=false for an unknown, already
// used, or expired token.
func (s *Store[T]) Consume(id string) (T, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.pending[id]
	delete(s.pending, id)
	if !ok || s.now().After(e.expires) {
		var zero T
		return zero, false
	}
	return e.payload, true
}

// Peek reads a payload without redeeming it, for the rare flow that needs to
// look at staged state before deciding to consume it (the passkey
// second-factor challenge reads the pending user, then the finish step
// consumes the token). Never use it to authorize an action: only Consume's
// exactly-once semantics can do that.
func (s *Store[T]) Peek(id string) (T, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.pending[id]
	if !ok || s.now().After(e.expires) {
		var zero T
		return zero, false
	}
	return e.payload, true
}
