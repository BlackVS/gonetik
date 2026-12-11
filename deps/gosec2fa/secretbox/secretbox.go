// Package secretbox provides encryption at rest for credential secrets: a
// 32-byte master key stored beside the host's database (0600), AES-256-GCM
// with a random nonce per value, and the record identity bound in as AAD so
// ciphertexts cannot be swapped between rows.
//
// The Sealer interface is what the rest of the module consumes; hosts that
// cannot manage a key yet plug in Plain and migrate later via Reseal.
package secretbox

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// KeySize is the master key length.
const KeySize = 32

// Sealer encrypts small secrets bound to a record identity (aad).
type Sealer interface {
	Seal(plaintext, aad []byte) ([]byte, error)
	Open(sealed, aad []byte) ([]byte, error)
}

// AAD builds the canonical record-binding AAD, e.g. AAD("user-totp", "42").
// Bind to an immutable id (a row id), never a mutable column (a name), so a
// ciphertext copied into a different row cannot be decrypted there.
func AAD(kind, id string) []byte {
	return fmt.Appendf(nil, "%s:%s", kind, id)
}

// Plain is the no-op Sealer: plaintext at rest. It exists so hosts without
// key management can adopt the module first and add a Box later — a
// deliberate, visible choice, unlike meshwarden's silent plaintext seeds.
type Plain struct{}

func (Plain) Seal(plaintext, _ []byte) ([]byte, error) {
	return append([]byte(nil), plaintext...), nil
}

func (Plain) Open(sealed, _ []byte) ([]byte, error) {
	return append([]byte(nil), sealed...), nil
}

// Box seals and opens secrets with the master key.
type Box struct {
	aead cipher.AEAD
	key  []byte // retained for deterministic subkey derivation
}

// New builds a Box from raw key material (KeySize bytes).
func New(key []byte) (*Box, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("master key: got %d bytes, want %d", len(key), KeySize)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Box{aead: aead, key: append([]byte(nil), key...)}, nil
}

// LoadOrCreate reads the master key from path, generating it on first run.
//
// The 0600/0700 modes are a real, enforced access restriction on POSIX
// (owner-only). On Windows they are not: Go's os package only maps the
// owner-write bit to the read-only attribute, so hosts must harden the
// directory with NTFS ACLs themselves (icacls or equivalent).
func LoadOrCreate(path string) (*Box, error) {
	key, err := os.ReadFile(path)
	switch {
	case err == nil:
	case errors.Is(err, os.ErrNotExist):
		key = make([]byte, KeySize)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(path, key, 0o600); err != nil {
			return nil, fmt.Errorf("write master key: %w", err)
		}
	default:
		return nil, fmt.Errorf("read master key: %w", err)
	}
	return New(key)
}

// Seal encrypts plaintext, binding aad into the authentication tag. Output
// is nonce || ciphertext.
func (b *Box) Seal(plaintext, aad []byte) ([]byte, error) {
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return b.aead.Seal(nonce, nonce, plaintext, aad), nil
}

// Open decrypts a Seal output with the same aad.
func (b *Box) Open(sealed, aad []byte) ([]byte, error) {
	ns := b.aead.NonceSize()
	if len(sealed) < ns {
		return nil, errors.New("sealed value too short")
	}
	return b.aead.Open(nil, sealed[:ns], sealed[ns:], aad)
}

// DeriveHex returns a deterministic hex subkey of nBytes for the given
// label, via HKDF-SHA256 over the master key. Same label always yields the
// same value — for secrets that must be reproducible without being stored.
func (b *Box) DeriveHex(label string, nBytes int) (string, error) {
	out, err := hkdf.Key(sha256.New, b.key, nil, label, nBytes)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(out), nil
}

// Reseal migrates one sealed value from oldS to newS (master-key rotation).
// It tolerates values already migrated — it tries newS first and returns
// them unchanged — so an interrupted rotation is resumable by rerunning it
// over every row.
//
// The already-migrated probe is skipped when newS is Plain: Plain.Open
// accepts any bytes, so probing with it would hand back raw ciphertext as
// "already migrated" — and a host moving off key management would delete
// the old key believing its secrets were decrypted, losing every one.
func Reseal(oldS, newS Sealer, sealed, aad []byte) ([]byte, error) {
	if !isPlain(newS) {
		if _, err := newS.Open(sealed, aad); err == nil {
			return sealed, nil
		}
	}
	pt, err := oldS.Open(sealed, aad)
	if err != nil {
		return nil, fmt.Errorf("reseal: value opens under neither key: %w", err)
	}
	return newS.Seal(pt, aad)
}

func isPlain(s Sealer) bool {
	switch s.(type) {
	case Plain, *Plain:
		return true
	}
	return false
}
