package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/BlackVS/gonetik/internal/authflow"
	"github.com/BlackVS/gonetik/internal/capability"

	"github.com/BlackVS/gonetik/internal/webui"
)

// WebAuthn credentials, two kinds. A PASSKEY (resident, user-verified) is a
// full multi-factor credential: it signs the user in alone via the
// discoverable ("usernameless") login and satisfies auth.require_2fa on its
// own. A SECURITY KEY (non-resident, touch-only — gosec2fa v0.5.0) is a
// classic second factor, GitHub-style: it completes the 2FA step after the
// password but never a login by itself — the registration contract decides
// the kind, and the module's discoverable path refuses SecondFactorOnly
// credentials regardless of the assertion's flags. Registration of either
// kind requires a live user session.
//
// The ceremonies live in gosec2fa's webauthnx.Manager (sign-counter
// persistence, clone refusal; UV demanded per profile) and the login paths
// in authflow.Flow; this file translates between them and the web UI's
// surface.

// userInfoByID loads the UserInfo the passkey ceremonies need.
func (ws webSessions) userInfoByID(ctx context.Context, userID int64) (authflow.UserInfo, error) {
	u, err := ws.s.Store.UserByID(ctx, userID)
	if err != nil {
		return authflow.UserInfo{}, err
	}
	return authflow.UserInfo{ID: flowID(u.ID), Name: u.Username}, nil
}

// --- registration (account page; requires a live user session) ---

// BeginPasskeyRegistration returns the creation options for a new passkey.
func (ws webSessions) BeginPasskeyRegistration(ctx context.Context, userID int64) ([]byte, string, error) {
	_, wam, err := ws.s.authStack()
	if err != nil {
		return nil, "", err
	}
	if wam == nil {
		return nil, "", ws.passkeyUnavailable(capability.Passkey)
	}
	info, err := ws.userInfoByID(ctx, userID)
	if err != nil {
		return nil, "", err
	}
	return wam.BeginRegistration(ctx, info)
}

// FinishPasskeyRegistration validates the attestation and stores the key.
func (ws webSessions) FinishPasskeyRegistration(ctx context.Context, userID int64, ceremony, nickname string, r *http.Request) error {
	_, wam, err := ws.s.authStack()
	if err != nil {
		return err
	}
	if wam == nil {
		return ws.passkeyUnavailable(capability.Passkey)
	}
	info, err := ws.userInfoByID(ctx, userID)
	if err != nil {
		return err
	}
	if err := wam.FinishRegistration(ctx, info, ceremony, nickname, r); err != nil {
		if errors.Is(err, authflow.ErrCeremonyExpired) {
			return fmt.Errorf("this registration expired; start again")
		}
		// webauthnx already prefixes "could not register this passkey"; don't
		// double it. Surface a single clean sentence.
		return fmt.Errorf("could not register this passkey")
	}
	ws.s.auditAuth(ctx, "auth.passkey_added", "user:"+info.Name, webui.ClientIP(r), nickname)
	return nil
}

// BeginSecurityKeyRegistration returns the creation options for a hardware
// key registered as a classic second factor: non-resident (nothing stored on
// the key) and touch-only. The relaxed profile is safe precisely because the
// credential is stored SecondFactorOnly — it can never complete a login
// without the password.
func (ws webSessions) BeginSecurityKeyRegistration(ctx context.Context, userID int64) ([]byte, string, error) {
	_, wam, err := ws.s.authStack()
	if err != nil {
		return nil, "", err
	}
	if wam == nil {
		return nil, "", ws.passkeyUnavailable(capability.HardwareFactor)
	}
	info, err := ws.userInfoByID(ctx, userID)
	if err != nil {
		return nil, "", err
	}
	return wam.BeginSecurityKeyRegistration(ctx, info)
}

// FinishSecurityKeyRegistration validates the attestation and stores the
// credential flagged SecondFactorOnly.
func (ws webSessions) FinishSecurityKeyRegistration(ctx context.Context, userID int64, ceremony, nickname string, r *http.Request) error {
	_, wam, err := ws.s.authStack()
	if err != nil {
		return err
	}
	if wam == nil {
		return ws.passkeyUnavailable(capability.HardwareFactor)
	}
	info, err := ws.userInfoByID(ctx, userID)
	if err != nil {
		return err
	}
	if err := wam.FinishSecurityKeyRegistration(ctx, info, ceremony, nickname, r); err != nil {
		if errors.Is(err, authflow.ErrCeremonyExpired) {
			return fmt.Errorf("this registration expired; start again")
		}
		return fmt.Errorf("could not register this security key")
	}
	// The same audit action as a passkey — one credential table, one trail —
	// with the kind in the detail, since a 2FA-only key has a narrower reach.
	detail := "security key"
	if nickname != "" {
		detail = nickname + " (security key)"
	}
	ws.s.auditAuth(ctx, "auth.passkey_added", "user:"+info.Name, webui.ClientIP(r), detail)
	return nil
}

// --- login (discoverable: no username typed) ---

// BeginPasskeyLogin returns assertion options for a usernameless login.
func (ws webSessions) BeginPasskeyLogin(ctx context.Context, ip string) ([]byte, string, error) {
	fl, _, err := ws.s.authStack()
	if err != nil {
		return nil, "", err
	}
	return fl.BeginPasskeyLogin(ctx, ip)
}

// FinishPasskeyLogin validates the assertion and mints a session. A passkey
// is a full multi-factor credential, so it completes the login on its own.
func (ws webSessions) FinishPasskeyLogin(ctx context.Context, ceremony, ip string, r *http.Request) (*http.Cookie, error) {
	fl, _, err := ws.s.authStack()
	if err != nil {
		return nil, err
	}
	step, err := fl.FinishPasskeyLogin(ctx, ceremony, ip, r)
	if err != nil {
		return nil, err
	}
	res, err := ws.completeUserLogin(ctx, step, ip)
	if err != nil {
		return nil, err
	}
	return res.Cookie, nil
}

// --- second factor ("Use a security key" on the code step) ---

// BeginSecurityKeyStepUp starts the step-up assertion: the pending login
// already proved the password, so the challenge is restricted to that
// user's credentials — security keys and passkeys alike, so one button
// serves both kinds — and demands a touch, not a PIN (the password covered
// knowledge). The pending handle is only peeked — tapping again re-mints a
// ceremony without spending the one-shot login.
func (ws webSessions) BeginSecurityKeyStepUp(ctx context.Context, handle, ip string) ([]byte, string, error) {
	fl, _, err := ws.s.authStack()
	if err != nil {
		return nil, "", err
	}
	return fl.BeginSecurityKeyStepUp(ctx, handle, ip)
}

// FinishSecurityKeyStepUp completes a password+key login. A stale ceremony
// keeps the pending login alive (the user taps again); only an evaluated
// assertion — accepted or rejected — spends the handle.
func (ws webSessions) FinishSecurityKeyStepUp(ctx context.Context, pendingHandle, ceremony, ip string, r *http.Request) (webui.LoginResult, error) {
	fl, _, err := ws.s.authStack()
	if err != nil {
		return webui.LoginResult{}, err
	}
	step, err := fl.FinishSecurityKeyStepUp(ctx, pendingHandle, ceremony, ip, r)
	return ws.stepToResult(ctx, step, ip, err)
}

func (ws webSessions) passkeyUnavailable(id capability.ID) error {
	if ws.s.PasskeyFactory == nil {
		return (capability.Set{}).Require(id)
	}
	return fmt.Errorf("passkeys and security keys require a hostname in api.external_url, not an IP address")
}
