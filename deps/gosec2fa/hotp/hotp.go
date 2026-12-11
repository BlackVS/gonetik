// Package hotp implements RFC 4226 HMAC-based one-time passwords: the
// counter-based primitive that time-based codes (package totp) are built on.
// Kept as a leaf package with no module imports so it is trivially testable
// against the RFC vectors.
package hotp

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"hash"
)

// Algorithm selects the HMAC hash. SHA1 is the zero value because it is what
// every authenticator app implements by default.
type Algorithm int

const (
	SHA1 Algorithm = iota
	SHA256
	SHA512
)

// String returns the otpauth:// parameter spelling of the algorithm.
func (a Algorithm) String() string {
	switch a {
	case SHA256:
		return "SHA256"
	case SHA512:
		return "SHA512"
	default:
		return "SHA1"
	}
}

// New returns the hash constructor for HMAC.
func (a Algorithm) New() func() hash.Hash {
	switch a {
	case SHA256:
		return sha256.New
	case SHA512:
		return sha512.New
	default:
		return sha1.New
	}
}

// KeySize is the RFC 4226 §4 recommended key length for the algorithm: the
// HMAC hash's output size (20/32/64 bytes).
func (a Algorithm) KeySize() int {
	switch a {
	case SHA256:
		return 32
	case SHA512:
		return 64
	default:
		return 20
	}
}

// DefaultDigits is what every authenticator app renders.
const DefaultDigits = 6

// Code returns the RFC 4226 code for one counter value. digits outside 1..9
// falls back to DefaultDigits.
func Code(key []byte, counter uint64, alg Algorithm, digits int) string {
	if digits < 1 || digits > 9 {
		digits = DefaultDigits
	}
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(alg.New(), key)
	mac.Write(buf[:])
	sum := mac.Sum(nil)

	// RFC 4226 §5.3 dynamic truncation.
	offset := sum[len(sum)-1] & 0x0f
	truncated := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	mod := uint32(1)
	for range digits {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, truncated%mod)
}

// Validate checks code against counters [counter, counter+lookAhead],
// comparing each candidate in constant time. It returns the counter that
// matched; the caller persists matched+1 as the next expected counter so the
// same code can never be replayed.
//
// Every candidate is checked regardless of an earlier match — no early
// exit — so verification time does not reveal which counter in the window
// matched. (An early return would leak the client's position in the
// window; meshwarden paid for this invariant deliberately and the
// migration review caught its loss.)
func Validate(key []byte, code string, counter uint64, lookAhead uint, alg Algorithm, digits int) (matched uint64, ok bool) {
	// The window is iterated by count, not by comparing against
	// counter+lookAhead: that sum wraps at MaxUint64, where a bound-based
	// loop would reject every code (silent lockout) — the window instead
	// clips at the counter space's end.
	c := counter
	for i := uint(0); ; i++ {
		if subtle.ConstantTimeCompare([]byte(Code(key, c, alg, digits)), []byte(code)) == 1 && !ok {
			matched, ok = c, true
		}
		if i == lookAhead {
			break
		}
		c++
		if c == 0 {
			break // wrapped past the end of the counter space
		}
	}
	return matched, ok
}
