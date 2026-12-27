package authflow

import (
	"context"
	"errors"

	"github.com/BlackVS/gonetik/deps/gosec2fa/recovery"
	"github.com/BlackVS/gonetik/deps/gosec2fa/totp"
)

// Voluntary enrollment: the settings-page flow for a user with a live
// session. Unlike forced enrollment (which stages the seed in memory), the
// pending seed is persisted sealed-but-unconfirmed, so the QR survives a
// page reload; it grants nothing until a valid code confirms it.

// Sentinel errors hosts branch on (status codes, messages) with errors.Is.
var (
	ErrAlreadyEnrolled = errors.New("authflow: an authenticator is already enrolled")
	ErrNoEnrollment    = errors.New("authflow: no enrollment in progress")
	ErrBadCode         = errors.New("authflow: bad code")
)

// actorFor resolves the audit actor: the username when the id resolves,
// the opaque id otherwise — audit trails read names, not row ids.
func (f *Flow) actorFor(ctx context.Context, userID string) string {
	if u, err := f.cfg.Users.UserByID(ctx, userID); err == nil {
		return "user:" + u.Name
	}
	return "user:" + userID
}

// StartTOTPEnroll stages a new authenticator for the user and returns the
// enrollment material to render (QR of otpauthURL plus the manual key).
// Re-enrolling over a confirmed authenticator is refused — disable it
// first — and the check fails closed on storage errors. ip is the client
// address, recorded on the audit event (pass "" when unknown): initiation
// is audited as well as confirmation, so an enrollment staged from a
// hijacked session leaves an attributed trail even if never confirmed.
func (f *Flow) StartTOTPEnroll(ctx context.Context, userID, ip string) (secretKey, otpauthURL string, err error) {
	if f.cfg.TOTP == nil {
		return "", "", errors.New("TOTP is not enabled")
	}
	u, err := f.cfg.Users.UserByID(ctx, userID)
	if err != nil || u.Disabled {
		return "", "", errors.New("unknown or disabled user")
	}
	existing, ok, err := f.cfg.TOTP.TOTP(ctx, userID)
	if err != nil {
		return "", "", storageError{cause: err}
	}
	if ok && existing.Confirmed {
		return "", "", ErrAlreadyEnrolled
	}
	params := f.cfg.TOTPParams
	seed, err := totp.NewKey(params.Algorithm)
	if err != nil {
		return "", "", err
	}
	sealed, err := f.cfg.Sealer.Seal(seed, f.aad(userID))
	if err != nil {
		return "", "", storageError{msg: "could not store the authenticator", cause: err}
	}
	if err := f.cfg.TOTP.SetTOTP(ctx, userID, TOTPCredential{Sealed: sealed, Params: params}); err != nil {
		return "", "", storageError{cause: err}
	}
	f.audit(ctx, "auth.2fa_enroll_started", "user:"+u.Name, ip, "totp")
	return totp.SecretKey(seed), params.URL(f.cfg.Issuer, u.Name, seed), nil
}

// ConfirmTOTPEnroll turns the staged authenticator live once the user
// proves possession with a valid code, and mints a fresh set of recovery
// codes (shown once, never persisted in plaintext). ip is the client
// address, recorded on the audit event (pass "" when unknown).
func (f *Flow) ConfirmTOTPEnroll(ctx context.Context, userID, code, ip string) ([]string, error) {
	if f.cfg.TOTP == nil {
		return nil, errors.New("TOTP is not enabled")
	}
	cred, ok, err := f.cfg.TOTP.TOTP(ctx, userID)
	if err != nil {
		return nil, storageError{cause: err}
	}
	if !ok {
		return nil, ErrNoEnrollment
	}
	if cred.Confirmed {
		return nil, ErrAlreadyEnrolled
	}
	seed, err := f.cfg.Sealer.Open(cred.Sealed, f.aad(userID))
	if err != nil {
		return nil, storageError{msg: "could not read the staged authenticator", cause: err}
	}
	step, ok := cred.Params.Verify(seed, code, f.now(), 0)
	if !ok {
		return nil, ErrBadCode
	}
	cred.Confirmed = true
	cred.LastStep = step
	if err := f.cfg.TOTP.SetTOTP(ctx, userID, cred); err != nil {
		return nil, storageError{cause: err}
	}

	var codes []string
	if f.cfg.Recovery != nil {
		var hashes []string
		codes, hashes, err = recovery.New(f.cfg.RecoveryCodes)
		if err != nil {
			return nil, err
		}
		if err := f.cfg.Recovery.ReplaceRecoveryCodes(ctx, userID, hashes); err != nil {
			return nil, storageError{cause: err}
		}
	}
	f.audit(ctx, "auth.2fa_enrolled", f.actorFor(ctx, userID), ip, "totp")
	return codes, nil
}

// DisableTOTP removes the user's authenticator and their recovery codes.
// The host is responsible for the guardrails around it: require the current
// password (or a fresh step-up) first, and kill the user's other sessions
// after (bump the credential generation). ip is recorded on the audit event.
func (f *Flow) DisableTOTP(ctx context.Context, userID, ip string) error {
	if f.cfg.TOTP == nil {
		return errors.New("TOTP is not enabled")
	}
	// Disabling the authenticator also removes its recovery codes. A
	// retained key without a ceremony adapter would then block every login.
	if f.cfg.Passkeys == nil {
		regular, hardware, err := f.cfg.FactorInventory.EnrolledKeys(ctx, userID)
		if err != nil {
			return storageError{cause: err}
		}
		if regular || hardware {
			return ErrFactorUnavailable
		}
	}
	if err := f.cfg.TOTP.DeleteTOTP(ctx, userID); err != nil {
		return storageError{cause: err}
	}
	if f.cfg.Recovery != nil {
		if err := f.cfg.Recovery.ReplaceRecoveryCodes(ctx, userID, nil); err != nil {
			return storageError{cause: err}
		}
	}
	f.audit(ctx, "auth.2fa_disabled", f.actorFor(ctx, userID), ip, "totp")
	return nil
}

// RegenerateRecovery replaces the user's recovery codes with a fresh set. ip
// is recorded on the audit event.
func (f *Flow) RegenerateRecovery(ctx context.Context, userID, ip string) ([]string, error) {
	if f.cfg.Recovery == nil {
		return nil, errors.New("recovery codes are not enabled")
	}
	codes, hashes, err := recovery.New(f.cfg.RecoveryCodes)
	if err != nil {
		return nil, err
	}
	if err := f.cfg.Recovery.ReplaceRecoveryCodes(ctx, userID, hashes); err != nil {
		return nil, storageError{cause: err}
	}
	f.audit(ctx, "auth.recovery_regenerated", f.actorFor(ctx, userID), ip, "")
	return codes, nil
}
