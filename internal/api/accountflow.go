package api

// Account 2FA management, delegated to the same gosec2fa flow the login
// path uses. The web UI calls these through the Sessions interface it
// already borrows, so one implementation of "stage a seed, confirm it,
// mint recovery codes, clear the factor" serves both the forced-enrollment
// login step and the account page — and the UI never touches a seed, the
// secret box, or the code verifier.
//
// The guardrails around these actions (the current-password check before a
// disable, revoking the user's other sessions) stay in the web UI, where
// the session lives.

import (
	"context"
	"errors"
	"fmt"

	"github.com/BlackVS/gonetik/internal/authflow"

	"github.com/BlackVS/gonetik/internal/webui"
)

// StartTOTPEnroll stages an unconfirmed authenticator and returns the
// enrollment material to render. A confirmed authenticator must be
// disabled first — the flow refuses to overwrite one, which is what keeps
// an accidental re-submit from silently turning a working factor off.
func (ws webSessions) StartTOTPEnroll(ctx context.Context, userID int64, ip string) (string, string, error) {
	fl, _, err := ws.s.authStack()
	if err != nil {
		return "", "", err
	}
	key, url, err := fl.StartTOTPEnroll(ctx, flowID(userID), ip)
	if errors.Is(err, authflow.ErrAlreadyEnrolled) {
		// The UI separates this expected refusal (409) from a storage
		// failure (500), which must fail closed.
		return "", "", webui.ErrAlreadyEnrolled
	}
	return key, url, ws.flowErr("start totp enroll", err)
}

// ConfirmTOTPEnroll activates the staged authenticator once the user proves
// possession, and returns the one-time recovery codes to display.
func (ws webSessions) ConfirmTOTPEnroll(ctx context.Context, userID int64, code, ip string) ([]string, error) {
	fl, _, err := ws.s.authStack()
	if err != nil {
		return nil, err
	}
	codes, err := fl.ConfirmTOTPEnroll(ctx, flowID(userID), code, ip)
	switch {
	case errors.Is(err, authflow.ErrBadCode):
		// A client error (wrong code) — the handler maps it to 400.
		return nil, webui.ErrBadCode
	case errors.Is(err, authflow.ErrNoEnrollment), errors.Is(err, authflow.ErrAlreadyEnrolled):
		return nil, webui.ErrEnrollExpired
	}
	// err here is nil or a genuine server fault (storage, sealer); the
	// handler maps the latter to 500, never 400.
	return codes, ws.flowErr("confirm totp enroll", err)
}

// DisableTOTP clears the authenticator and its recovery codes. The caller
// checks the current password first and drops the user's sessions after.
func (ws webSessions) DisableTOTP(ctx context.Context, userID int64, ip string) error {
	fl, _, err := ws.s.authStack()
	if err != nil {
		return err
	}
	err = fl.DisableTOTP(ctx, flowID(userID), ip)
	if err == authflow.ErrFactorUnavailable {
		return fmt.Errorf("%w. %s", webui.ErrKeepTOTP, ws.keyGuidance())
	}
	return ws.flowErr("disable totp", err)
}

// RegenerateRecovery replaces the user's recovery codes with a fresh set.
func (ws webSessions) RegenerateRecovery(ctx context.Context, userID int64, ip string) ([]string, error) {
	fl, _, err := ws.s.authStack()
	if err != nil {
		return nil, err
	}
	codes, err := fl.RegenerateRecovery(ctx, flowID(userID), ip)
	return codes, ws.flowErr("regenerate recovery", err)
}

// TOTPEnrolled reports whether a CONFIRMED authenticator exists. The error
// is returned, never swallowed: guessing "not enrolled" on a storage
// failure would let an enroll POST silently reset a working second factor.
// It reads the TOTP credential directly rather than through the flow's
// UserFactors, which consults every factor store — a passkey-store fault
// must not take the TOTP section of the account page down with it.
func (ws webSessions) TOTPEnrolled(ctx context.Context, userID int64) (bool, error) {
	cred, ok, err := flowStore{ws.s.Store}.TOTP(ctx, flowID(userID))
	if err != nil {
		if ws.s.Logger != nil {
			ws.s.Logger.Error("auth flow storage error", "op", "totp lookup", "cause", err)
		}
		return false, webui.ErrStorage
	}
	return ok && cred.Confirmed, nil
}
