// Package ratelimit throttles authentication failures. FailureLimiter is
// the interface the auth flow consumes; two in-memory implementations ship —
// Window (per-IP burst, gonetik style) and Lockout (per-user lock,
// meshwarden style). Both are deliberately in-memory: a restart forgiving
// the counters hands an attacker nothing durable. Hosts needing shared
// state across instances implement the interface over Redis or similar.
//
// Call Allowed before comparing anything (so throttled attempts burn no
// work and no one-shot state), Fail on every failed attempt, and OK after a
// success.
package ratelimit

import "time"

// FailureLimiter tracks authentication failures per key (an IP, a
// username — whatever the deployment considers the resource under attack).
type FailureLimiter interface {
	// Allowed reports whether an attempt for key may proceed and, when it
	// may not, how long until it may.
	Allowed(key string) (retryAfter time.Duration, ok bool)
	// Fail records a failure; true means this failure just tripped a
	// lockout, so the caller audits that transition exactly once.
	Fail(key string) (lockedNow bool)
	// OK clears key's failure history after a successful authentication.
	OK(key string)
}
