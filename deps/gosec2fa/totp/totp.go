// Package totp implements RFC 6238 time-based one-time passwords with
// configurable algorithm, digits, period and skew, plus the replay-guard
// contract both donor projects converged on: Verify returns the matched step
// and the caller persists it, so a code can never be accepted twice.
//
// The zero Params value is what every authenticator app implements by
// default (SHA-1, 6 digits, 30-second period, ±1 step skew); package-level
// Code/Verify/URL wrappers use it directly.
package totp

import (
	"crypto/rand"
	"encoding/base32"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/BlackVS/gonetik/deps/gosec2fa/hotp"
)

// Defaults applied by Params.withDefaults.
const (
	DefaultDigits = 6
	DefaultPeriod = 30 * time.Second
	DefaultSkew   = 1
	// NoSkew configures exact-step-only verification. The zero value of
	// Params.Skew means the ±1 default (so the zero Params matches what
	// authenticator apps implement); a host that wants zero tolerance must
	// say so explicitly with this named value, not with a bare -1.
	NoSkew = -1
)

// Params are the TOTP parameters for one credential. Persist them alongside
// the key: they are part of the credential, and the otpauth URL advertises
// them to the authenticator.
type Params struct {
	Algorithm hotp.Algorithm // default SHA1
	Digits    int            // default 6
	Period    time.Duration  // default 30s
	// Skew is the accepted steps each side of now. 0 means the ±1 default
	// (the zero Params value is the authenticator-app standard); for
	// exact-step-only verification use NoSkew — a plain 0 will NOT do it.
	Skew int
}

func (p Params) withDefaults() Params {
	if p.Digits == 0 {
		p.Digits = DefaultDigits
	}
	if p.Period <= 0 {
		p.Period = DefaultPeriod
	}
	if p.Skew == 0 {
		p.Skew = DefaultSkew
	} else if p.Skew < 0 {
		p.Skew = 0
	}
	return p
}

// NewKey returns a fresh random key sized for the algorithm (RFC 4226 §4:
// the HMAC hash's output length).
func NewKey(alg hotp.Algorithm) ([]byte, error) {
	key := make([]byte, alg.KeySize())
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return key, nil
}

// NewSeed returns a fresh key for default (SHA-1) credentials. It is the
// donor projects' spelling of NewKey(hotp.SHA1).
func NewSeed() ([]byte, error) { return NewKey(hotp.SHA1) }

// Step is the RFC 6238 counter for an instant.
func (p Params) Step(t time.Time) int64 {
	p = p.withDefaults()
	return t.Unix() / int64(p.Period.Seconds())
}

// Code returns the code for a counter step.
func (p Params) Code(key []byte, step int64) string {
	p = p.withDefaults()
	return hotp.Code(key, uint64(step), p.Algorithm, p.Digits)
}

// Verify checks code against the key within the accepted window, rejecting
// replays: the matched step must be newer than lastStep (the newest step the
// account has already used). It returns the matched step so the caller can
// persist it — do that before treating the login as complete, so a replayed
// code loses the race.
//
// Every step in the window is checked regardless of an earlier match — no
// early exit — so verification time does not reveal which skew bucket the
// client's clock fell into.
func (p Params) Verify(key []byte, code string, now time.Time, lastStep int64) (step int64, ok bool) {
	p = p.withDefaults()
	current := p.Step(now)
	for s := current - int64(p.Skew); s <= current+int64(p.Skew); s++ {
		if s < 0 || s <= lastStep {
			continue // already used: replay
		}
		if _, match := hotp.Validate(key, code, uint64(s), 0, p.Algorithm, p.Digits); match && !ok {
			step, ok = s, true
		}
	}
	return step, ok
}

// URL builds the otpauth:// enrollment URI that authenticator apps scan.
// Issuer, account and every parameter are URL-encoded; non-default
// algorithm/digits/period are advertised so they survive the QR scan.
func (p Params) URL(issuer, account string, key []byte) string {
	p = p.withDefaults()
	q := url.Values{}
	q.Set("secret", SecretKey(key))
	q.Set("issuer", issuer)
	q.Set("algorithm", p.Algorithm.String())
	q.Set("digits", fmt.Sprint(p.Digits))
	q.Set("period", fmt.Sprint(int(p.Period.Seconds())))
	return "otpauth://totp/" + url.PathEscape(issuer+":"+account) + "?" + q.Encode()
}

// SecretKey is the base32 key users type when they cannot scan the QR.
func SecretKey(key []byte) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(key)
}

// ParseSecretKey decodes a manually-entered base32 secret, forgiving the
// ways humans and other tools mangle it: lowercase, spaces, dashes, padding.
func ParseSecretKey(s string) ([]byte, error) {
	norm := strings.ToUpper(strings.NewReplacer(" ", "", "-", "", "=", "").Replace(strings.TrimSpace(s)))
	return base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(norm)
}

// Package-level wrappers over the default Params, so callers migrating from
// the donor projects' totp packages keep one-line call sites.

// Step is Params{}.Step.
func Step(t time.Time) int64 { return Params{}.Step(t) }

// Code is Params{}.Code.
func Code(key []byte, step int64) string { return Params{}.Code(key, step) }

// Verify is Params{}.Verify.
func Verify(key []byte, code string, now time.Time, lastStep int64) (int64, bool) {
	return Params{}.Verify(key, code, now, lastStep)
}

// URL is Params{}.URL.
func URL(issuer, account string, key []byte) string { return Params{}.URL(issuer, account, key) }
