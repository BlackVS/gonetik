package api

// The second factor sits between password verification and session minting.
// The orchestration — one-shot pending handles, factor-aware retries,
// forced enrollment, the burn-the-step-before-the-session replay guard —
// lives in the shared gosec2fa module (authflow.Flow, extracted from this
// very file in step 1 of the migration and hardened by two reviews since).
// This file wires the flow to gonetik's stores and translates its Steps
// into the web UI's LoginResult shape; the invariants themselves are pinned
// by the module's test suite AND re-exercised end-to-end by
// twofactor_test.go in this package.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"time"

	"github.com/BlackVS/gonetik/internal/authflow"
	"github.com/BlackVS/gonetik/deps/gosec2fa/hotp"
	"github.com/BlackVS/gonetik/deps/gosec2fa/ratelimit"
	"github.com/BlackVS/gonetik/deps/gosec2fa/totp"

	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/webui"
)

const (
	// maxPendingAttempts caps second-factor guesses per pending login (the
	// per-IP limiter bounds the overall rate; this bounds one login).
	maxPendingAttempts = 5
	// recoveryCodeCount and confirmTTL are gonetik POLICY, passed to the
	// gosec2fa flow explicitly: a module release changing its defaults must
	// not silently resize recovery sheets or confirm windows here.
	recoveryCodeCount = 10
	confirmTTL        = 10 * time.Minute
)

// totpParams pins gonetik's TOTP parameters (SHA-1, 6 digits, 30s period, ±1
// step skew — the authenticator-app standard) as explicit policy rather than
// authflow's zero-value default. A gosec2fa release that reinterprets the
// zero Params (as v0.1.3 did when it added NoSkew) must not silently change
// how gonetik generates or verifies codes.
var totpParams = totp.Params{
	Algorithm: hotp.SHA1,
	Digits:    6,
	Period:    30 * time.Second,
	Skew:      1,
}

// ipLimiter is gonetik's per-IP failure limiter: a ratelimit.Window whose OK
// is a no-op. authflow.complete() clears a key on every successful login —
// right when the limiter is keyed by the account that just succeeded, but
// gonetik keys by client IP, where one account's success must not wipe the
// brute-force budget an attacker on the same IP is still burning. A sliding
// window ages out on its own, so dropping OK keeps the pre-adoption
// "failures persist for the whole window" guarantee.
type ipLimiter struct{ *ratelimit.Window }

func (ipLimiter) OK(string) {}

// limiter returns the failure limiter BOTH login surfaces charge: the
// gosec2fa flow (user logins) and the token endpoint (session.go), keyed by
// client IP via authflow.IPKey. One budget, not two — an attacker must not
// be able to alternate between the two doors to double their guesses per
// window, which is what a second counter here would hand them.
func (s *Server) limiter() ratelimit.FailureLimiter {
	s.flowMu.Lock()
	defer s.flowMu.Unlock()
	if s.Limiter == nil {
		s.Limiter = ipLimiter{ratelimit.NewWindow(loginWindow, loginBurst)}
	}
	return s.Limiter
}

// externalURLIsIP reports whether api.external_url resolves the WebAuthn RPID
// to an IP literal. RPIDs must be registrable hostnames, never IPs, so
// passkeys are unavailable on such a deployment — but password/TOTP/recovery
// logins must still work, so authStack disables only passkeys, it does not
// fail. The localhost fallback (empty external_url) is a hostname.
func externalURLIsIP(externalURL string) bool {
	if externalURL == "" {
		return false
	}
	u, err := url.Parse(externalURL)
	if err != nil {
		return false // let webauthnx.New surface the parse error
	}
	return net.ParseIP(u.Hostname()) != nil
}

// box returns the secret box (from the engine) for sealing TOTP seeds.
func (s *Server) box() *secret.Box {
	if s.Engine != nil && s.Engine.Box != nil {
		return s.Engine.Box
	}
	return s.Box
}

// authStack returns the server's login orchestrator and passkey manager,
// built once from the server's config. Lazily created so a Server literal
// (tests) needs no constructor; every configuration field it reads (Store,
// Box, Require2FA, ExternalURL, Listen, Limiter) is set before first use.
func (s *Server) authStack() (*authflow.Flow, authflow.PasskeyService, error) {
	s.flowMu.Lock()
	defer s.flowMu.Unlock()
	if s.authFlow != nil {
		return s.authFlow, s.waManager, nil
	}
	listen := s.Listen
	if listen == "" {
		listen = "127.0.0.1:9443"
	}
	// WebAuthn RPIDs must be registrable hostnames, never IPs. When
	// api.external_url is an IP literal, passkeys are simply unavailable (as
	// they were before the flow owned the manager) — password, TOTP and
	// recovery logins must still work, so this is a warning, not a failure
	// that would take the whole login surface down.
	var wam authflow.PasskeyService
	if externalURLIsIP(s.ExternalURL) {
		if s.Logger != nil {
			s.Logger.Warn("passkeys disabled: api.external_url is an IP address, not a valid WebAuthn RPID; browse via a hostname to enable passkeys",
				"external_url", s.ExternalURL)
		}
	} else if s.PasskeyFactory != nil {
		m, err := s.PasskeyFactory(s.ExternalURL, listen, confirmTTL, s.Store)
		if err != nil {
			return nil, nil, err
		}
		wam = m
	}
	var policy authflow.Policy
	switch s.Require2FA {
	case "all":
		policy = authflow.RequireAll
	case "admins":
		policy = authflow.RequireAdmins
	default:
		policy = authflow.RequireNone
	}
	// TOTP seeds are sealed at rest with the master-key box. Falling through
	// to authflow's plaintext default (secretbox.Plain) would silently store
	// second-factor secrets unencrypted, so require the box explicitly.
	box := s.box()
	if box == nil {
		return nil, nil, fmt.Errorf("cannot serve 2FA logins without the master-key box")
	}
	if s.Limiter == nil {
		s.Limiter = ipLimiter{ratelimit.NewWindow(loginWindow, loginBurst)}
	}
	fl, err := authflow.New(authflow.Config{
		Users:           flowStore{s.Store},
		TOTP:            flowStore{s.Store},
		Recovery:        flowStore{s.Store},
		Passkeys:        wam,
		FactorInventory: flowStore{s.Store},
		Sealer:          box, // *secret.Box implements secretbox.Sealer
		Issuer:          "gonetik",
		Limiter:         s.Limiter,
		Policy:          policy,

		TOTPParams:    totpParams,
		PendingTTL:    confirmTTL,
		MaxAttempts:   maxPendingAttempts,
		RecoveryCodes: recoveryCodeCount,
		// The auth.login audit and limiter clear wait for CommitLogin in
		// completeUserLogin, AFTER the session mint's storage reads — a
		// UserEpoch failure must not leave a phantom success in the audit
		// trail (step-2 review, finding 5).
		ManualCommit: true,

		// Closures so tests may set s.Now before first use and the audit
		// trail lands in the store like every other auth event.
		Now: func() time.Time {
			if s.Now != nil {
				return s.Now()
			}
			return time.Now()
		},
		Audit: func(ctx context.Context, e authflow.Event) {
			s.auditAuth(ctx, e.Action, e.Actor, e.IP, e.Detail)
		},
	})
	if err != nil {
		return nil, nil, err
	}
	s.authFlow, s.waManager = fl, wam
	return fl, wam, nil
}

// Only use after the user has proved their password or authenticated.
func (ws webSessions) keyGuidance() string {
	switch {
	case ws.s.PasskeyFactory == nil && externalURLIsIP(ws.s.ExternalURL):
		return "This edition does not support keys and the configured URL uses an IP address. Ask your administrator to restore key support and the original hostname."
	case ws.s.PasskeyFactory == nil:
		return "This edition does not support passkeys or security keys. Ask your administrator to restore key support or reset your second factors."
	case externalURLIsIP(ws.s.ExternalURL):
		return "The configured URL uses an IP address. Ask your administrator to restore the hostname used to register your key."
	default:
		return "Ask your administrator to check the passkey configuration."
	}
}

// flowErr translates the flow's storage sentinel for the UI: the flow keeps
// its message opaque on purpose (its error strings are shown to end users),
// carrying the cause only via errors.Unwrap — so this is the one place the
// cause gets logged, and the UI receives webui.ErrStorage, whose message a
// login card can render verbatim. Every other error passes through: the
// flow's remaining messages ("bad code", throttle waits) are user-facing by
// contract.
func (ws webSessions) flowErr(op string, err error) error {
	if err == authflow.ErrFactorUnavailable {
		return fmt.Errorf("%w. %s", err, ws.keyGuidance())
	}
	if err == nil || !errors.Is(err, authflow.ErrStorage) {
		return err
	}
	if ws.s.Logger != nil {
		ws.s.Logger.Error("auth flow storage error", "op", op, "cause", errors.Unwrap(err))
	}
	return webui.ErrStorage
}

// stepToResult translates a flow Step and its error contract (error with a
// Handle = rejected attempt, retry allowed on the re-minted handle; error
// without = the login is dead) into the web UI's LoginResult shape. ip is
// recorded on the session when the step completes the login.
func (ws webSessions) stepToResult(ctx context.Context, step authflow.Step, ip string, err error) (webui.LoginResult, error) {
	if err != nil {
		if step.Handle == "" {
			return webui.LoginResult{}, err
		}
		res := webui.LoginResult{
			Pending: step.Handle,
			TOTP:    step.Factors.TOTP, Passkeys: step.Factors.Passkeys, Recovery: step.Factors.Recovery,
		}
		if step.Kind == authflow.StepEnroll {
			res.MustEnroll, res.EnrollURL, res.EnrollKey = true, step.EnrollURL, step.EnrollKey
		}
		return res, err
	}
	switch step.Kind {
	case authflow.StepDone:
		return ws.completeUserLogin(ctx, step, ip)
	case authflow.StepEnroll:
		return webui.LoginResult{
			Pending: step.Handle, MustEnroll: true,
			EnrollURL: step.EnrollURL, EnrollKey: step.EnrollKey,
		}, nil
	default:
		return webui.LoginResult{
			Pending: step.Handle,
			TOTP:    step.Factors.TOTP, Passkeys: step.Factors.Passkeys, Recovery: step.Factors.Recovery,
		}, nil
	}
}

// completeUserLogin mints the full session for a user whose factors are
// all satisfied, then commits the login in the flow (the auth.login audit
// with the method as detail, and the limiter clear). The order matters:
// the epoch read and session creation come first, so a storage failure
// here leaves no phantom auth.login in the audit trail.
func (ws webSessions) completeUserLogin(ctx context.Context, step authflow.Step, ip string) (webui.LoginResult, error) {
	u := step.User
	id := parseFlowID(u.ID)
	scopes := []string{"read"}
	if u.Admin {
		scopes = []string{"admin"}
	}
	epoch, _, err := ws.s.Store.UserEpoch(ctx, id)
	if err != nil {
		if ws.s.Logger != nil {
			ws.s.Logger.Error("auth flow storage error", "op", "session epoch read", "cause", err)
		}
		return webui.LoginResult{}, webui.ErrStorage
	}
	sid, _ := ws.s.sessionStore().create(webSession{
		user: u.Name, userID: id, epoch: epoch, scopes: scopes, ip: ip,
	})
	ws.s.Store.TouchUserLogin(ctx, id)
	if fl, _, ferr := ws.s.authStack(); ferr == nil {
		fl.CommitLogin(ctx, step, ip)
	}
	return webui.LoginResult{Cookie: sessionCookieFor(sid)}, nil
}

// VerifyTOTP completes a login with an authenticator code.
func (ws webSessions) VerifyTOTP(ctx context.Context, handle, code, ip string) (webui.LoginResult, error) {
	fl, _, err := ws.s.authStack()
	if err != nil {
		return webui.LoginResult{}, err
	}
	step, err := fl.VerifyTOTP(ctx, handle, code, ip)
	return ws.stepToResult(ctx, step, ip, ws.flowErr("verify totp", err))
}

// VerifyRecovery completes a login with a single-use recovery code.
func (ws webSessions) VerifyRecovery(ctx context.Context, handle, code, ip string) (webui.LoginResult, error) {
	fl, _, err := ws.s.authStack()
	if err != nil {
		return webui.LoginResult{}, err
	}
	step, err := fl.VerifyRecovery(ctx, handle, code, ip)
	return ws.stepToResult(ctx, step, ip, ws.flowErr("verify recovery", err))
}

// ConfirmEnroll finishes forced enrollment: the code proves the user holds
// the staged seed. The returned recovery codes are displayed once and never
// stored in plaintext.
func (ws webSessions) ConfirmEnroll(ctx context.Context, handle, code, ip string) (webui.LoginResult, []string, error) {
	fl, _, err := ws.s.authStack()
	if err != nil {
		return webui.LoginResult{}, nil, err
	}
	step, codes, err := fl.ConfirmEnroll(ctx, handle, code, ip)
	res, rerr := ws.stepToResult(ctx, step, ip, ws.flowErr("confirm forced enroll", err))
	return res, codes, rerr
}
