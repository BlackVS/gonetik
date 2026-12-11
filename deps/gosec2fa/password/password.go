// Package password hashes and verifies first-factor passwords with
// argon2id. One leaf implementation so the PHC format and parameters cannot
// drift between a host's CLI, seeding scripts and login path.
package password

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Parameters follow the argon2id guidance in x/crypto (RFC 9106 second
// recommendation): 64 MiB memory, 1 pass, 4 lanes.
const (
	timeCost  = 1
	memoryKiB = 64 * 1024
	threads   = 4
	keyLen    = 32
	saltLen   = 16
)

// Hash returns the PHC-encoded argon2id hash of password.
func Hash(password string) (string, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, timeCost, memoryKiB, threads, keyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, memoryKiB, timeCost, threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

// Verify checks password against a PHC-encoded hash. The stored parameters
// are honored (so parameter bumps don't invalidate old hashes); needsRehash
// reports that they lag the current ones and the caller should re-hash on
// this successful login. Malformed input yields an error, never a panic.
func Verify(phc, password string) (ok, needsRehash bool, err error) {
	parts := strings.Split(phc, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, false, fmt.Errorf("unsupported password hash format")
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil {
		return false, false, fmt.Errorf("bad password hash version")
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil {
		return false, false, fmt.Errorf("bad password hash parameters")
	}
	if m == 0 || t == 0 || p == 0 {
		return false, false, fmt.Errorf("bad password hash parameters")
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, false, fmt.Errorf("bad password hash salt")
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(want) == 0 {
		return false, false, fmt.Errorf("bad password hash key")
	}
	got := argon2.IDKey([]byte(password), salt, t, m, p, uint32(len(want)))
	ok = subtle.ConstantTimeCompare(got, want) == 1
	needsRehash = ok && (version != argon2.Version || m != memoryKiB || t != timeCost || p != threads)
	return ok, needsRehash, nil
}

// DummyVerify burns the same work as a real verification so login timing
// does not reveal whether a username exists. Call it on the unknown-user
// path before rejecting.
func DummyVerify() {
	salt := make([]byte, saltLen)
	argon2.IDKey([]byte("gosec2fa-dummy-password"), salt, timeCost, memoryKiB, threads, keyLen)
}
