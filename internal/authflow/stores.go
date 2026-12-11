package authflow

import (
	"context"
	"errors"

	"github.com/BlackVS/gonetik/deps/gosec2fa/totp"
)

// ErrNotFound is what stores return for an unknown user.
var ErrNotFound = errors.New("authflow: not found")

// User is the flow's view of an account. IDs are opaque strings: hosts with
// numeric keys format them, hosts keyed by name pass the name.
type User struct {
	ID       string
	Name     string
	Disabled bool
	Admin    bool // feeds the RequireAdmins policy
}

// UserStore is the minimal read surface the flow needs. Hosts own user
// management; the flow only resolves and authenticates.
type UserStore interface {
	// UserByName resolves a login name; ErrNotFound when unknown.
	UserByName(ctx context.Context, name string) (User, error)
	UserByID(ctx context.Context, id string) (User, error)
	// PasswordHash returns the user's PHC hash; "" when no password is set.
	PasswordHash(ctx context.Context, id string) (string, error)
}

// PasswordRehasher is optional: hosts that also implement it get their
// hashes transparently upgraded on login when parameters lag.
type PasswordRehasher interface {
	SetPasswordHash(ctx context.Context, id, phc string) error
}

// PasswordReader is optional: hosts whose user row already carries the
// hash implement it and PasswordLogin makes one store round-trip instead
// of two (UserByName + PasswordHash). Return ErrNotFound for an unknown
// name; any other error reads as a storage failure, not a bad login.
type PasswordReader interface {
	UserWithPasswordHash(ctx context.Context, name string) (User, string, error)
}

// TOTPCredential is one user's enrolled authenticator. Params are part of
// the credential — persist them, don't assume the defaults.
type TOTPCredential struct {
	Sealed    []byte      // Sealer output (raw key under secretbox.Plain)
	Params    totp.Params //
	Confirmed bool        // false while enrollment awaits its first code
	LastStep  int64       // newest accepted step: the replay guard
}

// TOTPStore persists TOTP credentials, keyed by user.
type TOTPStore interface {
	// TOTP returns the user's credential; ok=false when none exists.
	TOTP(ctx context.Context, userID string) (TOTPCredential, bool, error)
	SetTOTP(ctx context.Context, userID string, c TOTPCredential) error
	// SetTOTPLastStep advances the replay guard. Implementations must never
	// move it backwards (SQL: WHERE totp_last_step < ?).
	SetTOTPLastStep(ctx context.Context, userID string, step int64) error
	DeleteTOTP(ctx context.Context, userID string) error
}

// RecoveryStore persists recovery-code hashes, keyed by user.
type RecoveryStore interface {
	ReplaceRecoveryCodes(ctx context.Context, userID string, hashes []string) error
	// ConsumeRecoveryCode atomically spends one code; used=false when the
	// hash matches nothing (wrong code or already spent).
	ConsumeRecoveryCode(ctx context.Context, userID, hash string) (used bool, err error)
	CountRecoveryCodes(ctx context.Context, userID string) (int, error)
}
