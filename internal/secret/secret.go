// Package secret provides encryption at rest for credentials and other
// small secrets. The mechanism (32-byte master key beside the database,
// AES-256-GCM, record identity bound in as AAD) now lives in the shared
// gosec2fa module — this package keeps gonetik's domain AAD vocabulary and
// re-exports the box so call sites and, critically, existing sealed rows
// stay exactly as they are: secretbox.AAD(kind, id) produces the same
// "kind:id" bytes these helpers always did (compat_test.go pins that).
package secret

import (
	"strconv"

	"github.com/BlackVS/gonetik/deps/gosec2fa/secretbox"
)

// Box seals and opens secrets with the master key.
type Box = secretbox.Box

func NotificationSettingsAAD() []byte { return secretbox.AAD("notification-settings", "1") }

func InstanceSigningKeyAAD() []byte { return secretbox.AAD("instance-signing-key-v1", "1") }

// New builds a Box from raw key material.
func New(key []byte) (*Box, error) { return secretbox.New(key) }

// LoadOrCreate reads the master key from path, generating it on first run.
// See secretbox.LoadOrCreate for the POSIX/Windows permission caveats; the
// caller (cmd/gonetik's open()) hardens the data directory on Windows via
// internal/fsperm.
func LoadOrCreate(path string) (*Box, error) { return secretbox.LoadOrCreate(path) }

// CredentialAAD is the AAD binding a sealed credential secret to its
// immutable database row id (not the mutable name column), so a ciphertext
// copied into a different row cannot be decrypted there.
func CredentialAAD(id int64) []byte {
	return secretbox.AAD("credential", strconv.FormatInt(id, 10))
}

// LegacyCredentialAAD is the original AAD scheme, which bound a credential's
// ciphertext to its (mutable) name rather than its row id. Kept only so rows
// sealed before the switch can be opened once and re-sealed under
// CredentialAAD — never use it for new seals.
func LegacyCredentialAAD(name string) []byte {
	return secretbox.AAD("credential", name)
}

// BinaryBackupPasswordAAD is the AAD binding a sealed on-router backup
// password to its immutable binary_backups row id.
func BinaryBackupPasswordAAD(backupID int64) []byte {
	return secretbox.AAD("binbackup-password", strconv.FormatInt(backupID, 10))
}

// CertificateCapturePasswordAAD binds a password to an immutable capture and
// device instance. Callers validate the canonical numeric/hex binding first.
func CertificateCapturePasswordAAD(deviceID int64, instanceID, operationID string) []byte {
	return []byte("certificate-capture-password-v1:" + strconv.FormatInt(deviceID, 10) + ":" + instanceID + ":" + operationID)
}

// WGPeerKeyAAD is the AAD binding a sealed retained WireGuard client private
// key to the peer's unique (per-interface) name.
func WGPeerKeyAAD(comment string) []byte {
	return secretbox.AAD("wgpeer", comment)
}

// UserTOTPAAD is the AAD binding a sealed TOTP seed to its users row id, so
// one user's second-factor ciphertext cannot be replayed into another's row.
func UserTOTPAAD(userID int64) []byte {
	return secretbox.AAD("user-totp", strconv.FormatInt(userID, 10))
}
