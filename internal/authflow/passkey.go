package authflow

import (
	"context"
	"errors"
	"github.com/BlackVS/gonetik/internal/capability"
	"net/http"
)

// Passkey glue: the flow drives webauthnx ceremonies and folds the results
// into the pending-login state machine.

func (f *Flow) passkeys() (PasskeyService, error) {
	if f.cfg.Passkeys == nil {
		return nil, (capability.Set{}).Require(capability.Passkey)
	}
	return f.cfg.Passkeys, nil
}

// BeginPasskeyLogin starts a discoverable (usernameless) login. A passkey
// registered by webauthnx is a full multi-factor credential (resident key +
// user verification), so a valid assertion completes the login on its own.
func (f *Flow) BeginPasskeyLogin(ctx context.Context, ip string) (optionsJSON []byte, ceremony string, err error) {
	m, err := f.passkeys()
	if err != nil {
		return nil, "", err
	}
	if wait, ok := f.cfg.Limiter.Allowed(f.limitKey("", ip)); !ok {
		return nil, "", errThrottledFor(wait)
	}
	return m.BeginDiscoverableLogin(ctx)
}

// FinishPasskeyLogin validates the assertion and completes the login.
func (f *Flow) FinishPasskeyLogin(ctx context.Context, ceremony, ip string, r *http.Request) (Step, error) {
	m, err := f.passkeys()
	if err != nil {
		return Step{}, err
	}
	var matched User
	userID, err := m.FinishDiscoverableLogin(ctx, ceremony, r, func(ctx context.Context, id string) (UserInfo, error) {
		u, err := f.cfg.Users.UserByID(ctx, id)
		if err != nil {
			return UserInfo{}, errors.New("unknown passkey")
		}
		if u.Disabled {
			return UserInfo{}, errors.New("account disabled")
		}
		matched = u
		return UserInfo{ID: u.ID, Name: u.Name}, nil
	})
	if err != nil {
		username := ""
		if userID != "" && matched.Name != "" {
			username = matched.Name
		}
		f.fail(ctx, username, ip, "passkey rejected: "+err.Error())
		if errors.Is(err, ErrCloneWarning) {
			return Step{}, errors.New("this passkey looks cloned; it has been refused — remove and re-register it")
		}
		return Step{}, errors.New("that passkey was not accepted")
	}
	return f.complete(ctx, matched, ip, "passkey")
}

// BeginPasskeyStepUp starts the "use a passkey instead" path on the
// second-factor step: the pending login already proved the first factor, so
// the assertion is restricted to that user's credentials. The handle is
// only peeked — the user can re-mint a ceremony by tapping again without
// spending their one shot.
func (f *Flow) BeginPasskeyStepUp(ctx context.Context, handle, ip string) (optionsJSON []byte, ceremony string, err error) {
	m, err := f.passkeys()
	if err != nil {
		return nil, "", err
	}
	p, ok := f.pending.Peek(handle)
	if !ok {
		return nil, "", errors.New("this login expired; start again")
	}
	u, err := f.cfg.Users.UserByID(ctx, p.userID)
	if err != nil {
		return nil, "", errors.New("this login expired; start again")
	}
	return m.BeginAssertion(ctx, UserInfo{ID: u.ID, Name: u.Name})
}

// FinishPasskeyStepUp completes a first-factor+passkey login. Order
// matters: nothing may spend the one-shot pending handle until the attempt
// can actually be evaluated. A stale ceremony leaves the pending login
// intact (the user taps again); only an evaluated assertion — accepted or
// rejected — consumes the handle.
func (f *Flow) FinishPasskeyStepUp(ctx context.Context, handle, ceremony, ip string, r *http.Request) (Step, error) {
	return f.finishWebAuthnStepUp(ctx, handle, ceremony, ip, r, false)
}

// BeginSecurityKeyStepUp starts the "insert your security key" path on the
// second-factor step (GitHub-style): the assertion is scoped to the pending
// user's credentials — security keys and passkeys alike — and demands a
// touch, not a PIN; the first factor already covered knowledge. Like
// BeginPasskeyStepUp, the handle is only peeked.
func (f *Flow) BeginSecurityKeyStepUp(ctx context.Context, handle, ip string) (optionsJSON []byte, ceremony string, err error) {
	m, err := f.passkeys()
	if err != nil {
		return nil, "", err
	}
	p, ok := f.pending.Peek(handle)
	if !ok {
		return nil, "", errors.New("this login expired; start again")
	}
	u, err := f.cfg.Users.UserByID(ctx, p.userID)
	if err != nil {
		return nil, "", errors.New("this login expired; start again")
	}
	return m.BeginSecondFactorAssertion(ctx, UserInfo{ID: u.ID, Name: u.Name})
}

// FinishSecurityKeyStepUp completes a first-factor+security-key login, with
// the same one-shot-handle semantics as FinishPasskeyStepUp.
func (f *Flow) FinishSecurityKeyStepUp(ctx context.Context, handle, ceremony, ip string, r *http.Request) (Step, error) {
	return f.finishWebAuthnStepUp(ctx, handle, ceremony, ip, r, true)
}

func (f *Flow) finishWebAuthnStepUp(ctx context.Context, handle, ceremony, ip string, r *http.Request, securityKey bool) (Step, error) {
	m, err := f.passkeys()
	if err != nil {
		return Step{}, err
	}
	p, ok := f.pending.Peek(handle)
	if !ok {
		return Step{}, errors.New("this login expired; start again")
	}
	u, err := f.cfg.Users.UserByID(ctx, p.userID)
	if err != nil || u.Disabled {
		return Step{}, errors.New("this login expired; start again")
	}
	info := UserInfo{ID: u.ID, Name: u.Name}
	method := "+passkey"
	if securityKey {
		err = m.FinishSecondFactorAssertion(ctx, info, ceremony, r)
		method = "+securitykey"
	} else {
		err = m.FinishAssertion(ctx, info, ceremony, r)
	}
	if errors.Is(err, ErrCeremonyExpired) {
		// Not an evaluated attempt: the handle survives, the user retries.
		return Step{}, errors.New("this sign-in expired; try again")
	}
	if err != nil {
		// A rejected assertion spends the handle like any wrong code.
		p, terr := f.takePending(handle, ip)
		if terr != nil {
			return Step{}, terr
		}
		return f.retryPending(ctx, p, ip, "passkey rejected")
	}
	p, err = f.takePending(handle, ip)
	if err != nil {
		return Step{}, err
	}
	return f.complete(ctx, u, ip, p.prefix+method)
}
