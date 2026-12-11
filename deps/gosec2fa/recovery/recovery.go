// Package recovery generates and hashes single-use recovery codes: the
// escape hatch when an authenticator is lost. Each code carries 80 bits of
// entropy, so a bare sha256 is safe against offline brute force — no
// password KDF needed. Do not lower the entropy and keep the bare hash.
package recovery

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

const (
	// DefaultCount is how many codes a fresh set contains.
	DefaultCount = 10
	groups       = 4
	groupChars   = 4
	// Crockford base32 without I, L, O, U: no ambiguous characters to
	// mistype off a printout.
	alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
)

// New returns n fresh codes (DefaultCount when n <= 0) in display form
// (xxxx-xxxx-xxxx-xxxx) together with the hashes to store, in matching
// order. The plaintext is shown once and never persisted.
func New(n int) (codes, hashes []string, err error) {
	if n <= 0 {
		n = DefaultCount
	}
	for range n {
		code, err := newCode()
		if err != nil {
			return nil, nil, err
		}
		codes = append(codes, code)
		hashes = append(hashes, Hash(code))
	}
	return codes, hashes, nil
}

func newCode() (string, error) {
	buf := make([]byte, groups*groupChars)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	var b strings.Builder
	for i, v := range buf {
		if i > 0 && i%groupChars == 0 {
			b.WriteByte('-')
		}
		// len(alphabet) is 32, a power of two, so masking is unbiased.
		b.WriteByte(alphabet[v&0x1f])
	}
	return b.String(), nil
}

// Hash canonicalizes a code (case, dashes and spaces are cosmetic — every
// non-alphanumeric rune is stripped) and returns its storage hash as sha256
// hex. Both donor projects' display styles hash identically through it.
func Hash(code string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(code) {
		if (r >= '0' && r <= '9') || (r >= 'A' && r <= 'Z') {
			b.WriteRune(r)
		}
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}
