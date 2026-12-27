// Package authflow orchestrates multi-factor logins: password (or any
// host-provided first factor) → second-factor challenge or forced
// enrollment → completion. It is gonetik's login state machine generalized
// over the module's store interfaces.
//
// Pending state lives in a one-shot intents store — never a cookie — so a
// half-finished login carries no authority at all and cannot be escalated
// into a session. The handle rides a hidden form field (or JSON token)
// through the login step swaps.
//
// The flow decides *whether* a login is complete; minting the session that
// represents it is the host's job (package session helps). Every Step with
// Kind StepDone carries the authenticated User and the method string to
// record as AMR.
package authflow

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/BlackVS/gonetik/deps/gosec2fa/intents"
	"github.com/BlackVS/gonetik/deps/gosec2fa/password"
	"github.com/BlackVS/gonetik/deps/gosec2fa/ratelimit"
	"github.com/BlackVS/gonetik/deps/gosec2fa/recovery"
	"github.com/BlackVS/gonetik/deps/gosec2fa/secretbox"
	"github.com/BlackVS/gonetik/deps/gosec2fa/totp"
)

// Policy is the require-2FA knob.
type Policy int

const (
	RequireNone   Policy = iota // 2FA used when enrolled, never forced
	RequireAdmins               // forced for User.Admin accounts
	RequireAll                  // forced for everyone
)

// ErrThrottled wraps every rate-limit rejection, so hosts can map it to a
// 429 with errors.Is.
var ErrThrottled = errors.New("too many failed attempts")

func errThrottledFor(wait time.Duration) error {
	return fmt.Errorf("%w; try again in %s", ErrThrottled, wait.Round(time.Second))
}

// ErrStorage marks a server-side fault — a failed store read or write, or a
// sealer failure — as opposed to bad user input; hosts map it to a 500 with
// errors.Is. The message is opaque by design — flow error strings are shown
// to end users, and the fault's cause must not leak to them — but the cause
// rides along for host-side logs via errors.Unwrap.
var ErrStorage = errors.New("authflow: storage error")

// storageError keeps the user-facing message opaque while carrying the
// underlying fault. errors.Is(err, ErrStorage) matches it and errors.Unwrap
// yields the cause; err.Error() never includes it. msg overrides the default
// ErrStorage message for faults with more specific copy (the sealer sites),
// without losing the sentinel.
type storageError struct {
	msg   string // "" → ErrStorage's message
	cause error
}

func (e storageError) Error() string {
	if e.msg != "" {
		return e.msg
	}
	return ErrStorage.Error()
}
func (e storageError) Is(target error) bool { return target == ErrStorage }
func (e storageError) Unwrap() error        { return e.cause }

// Event is one audit record. Hosts receive them via Config.Audit.
type Event struct {
	Action string // e.g. "auth.login_failed", "auth.lockout", "auth.2fa_enrolled", "auth.recovery_used"
	Actor  string // "user:<name>" or "user:?" when unresolved
	IP     string
	Detail string
}

// Config wires a Flow. Users is required; TOTP, Recovery and Passkeys are
// each optional — a nil store disables that factor.
type Config struct {
	Users    UserStore
	TOTP     TOTPStore
	Recovery RecoveryStore
	Passkeys PasskeyService
	// FactorInventory is independent of optional ceremony implementations.
	FactorInventory FactorInventory

	// Sealer encrypts TOTP seeds at rest; default secretbox.Plain{} (no
	// encryption — make the choice consciously and prefer a secretbox.Box).
	Sealer secretbox.Sealer
	// Issuer names this service in otpauth URLs; required when TOTP is set.
	Issuer string
	// TOTPParams are the parameters for new enrollments (zero value: the
	// authenticator-app defaults). Existing credentials keep their own.
	TOTPParams totp.Params
	// Limiter throttles failures; default ratelimit.NewWindow(time.Minute, 10).
	Limiter ratelimit.FailureLimiter
	// LimitByUser keys the limiter by account name instead of client IP:
	// meshwarden's model (protects the factor under attack, but lets a known
	// username be lockout-DoSed) versus gonetik's per-IP window. On a fully
	// successful login the key's failure history is cleared.
	LimitByUser bool
	Policy      Policy
	// PendingTTL bounds a half-finished login; default 10m.
	PendingTTL time.Duration
	// MaxAttempts caps second-factor guesses per pending login (the limiter
	// bounds the overall rate; this bounds one login); default 5.
	MaxAttempts int
	// RecoveryCodes is how many codes a fresh set contains, at enrollment
	// and regeneration; default recovery.DefaultCount. Hosts with their own
	// policy pass it explicitly so a module-default change cannot silently
	// resize their recovery sheets.
	RecoveryCodes int
	// ManualCommit defers the login's side effects. By default a StepDone
	// carries them already applied: the auth.login audit is emitted and the
	// limiter key cleared the moment the factors verify. A host whose own
	// completion can still fail (a session mint that reads storage) sets
	// ManualCommit and calls CommitLogin only after its commit is durable —
	// otherwise a storage error there leaves a phantom auth.login in the
	// audit trail.
	ManualCommit bool
	// Now is the clock, injectable for tests.
	Now func() time.Time
	// Audit receives security events; nil discards them.
	Audit func(ctx context.Context, e Event)
}

// StepKind says what the caller must do next.
type StepKind int

const (
	// StepDone: the login is complete; mint a session for Step.User.
	StepDone StepKind = iota
	// StepSecondFactor: challenge the user with one of Step.Factors,
	// carrying Step.Handle through the form.
	StepSecondFactor
	// StepEnroll: forced enrollment; render Step.EnrollURL as a QR plus
	// Step.EnrollKey, then ConfirmEnroll with Step.Handle.
	StepEnroll
)

// Factors is what a user can actually present to finish a login. Every path
// that routes a login to a step consults one lookup (userFactors) — a stale
// copy is exactly how a passkey-only user ends up staring at a code box.
type Factors struct {
	TOTP        bool // an authenticator is enrolled and confirmed
	Passkeys    bool // at least one passkey is registered
	Recovery    bool // at least one unused recovery code is left
	Unavailable bool // a stored key cannot be used with the current configuration
}

func (f Factors) none() bool { return !f.TOTP && !f.Passkeys && !f.Unavailable }

func (f Factors) blocked() bool {
	return f.Unavailable && !f.TOTP && !f.Passkeys && !f.Recovery
}

// Step is the flow's answer to "what happens next".
type Step struct {
	Kind    StepKind
	Handle  string  // pending-login handle (StepSecondFactor, StepEnroll)
	Factors Factors // StepSecondFactor: the challenges worth rendering

	EnrollURL string // StepEnroll: otpauth:// URL for the QR
	EnrollKey string // StepEnroll: base32 secret for manual entry

	User   User   // StepDone
	Method string // StepDone: how the login was proven ("password+totp", ...)
}

type pendingLogin struct {
	userID   string
	username string
	ip       string
	prefix   string // method prefix: "password" or "stepup"
	attempts int
	// enrollSeed is set only for forced enrollment: the staged seed lives in
	// memory until the user proves possession, so an abandoned enrollment
	// leaves nothing behind. Same trust domain as the master key.
	enrollSeed []byte
}

// Flow is the login orchestrator. Create one per service with New.
type Flow struct {
	cfg     Config
	pending *intents.Store[pendingLogin]
}

// New validates cfg and builds a Flow.
func New(cfg Config) (*Flow, error) {
	if cfg.FactorInventory == nil {
		return nil, errors.New("authflow: Config.FactorInventory is required")
	}
	if cfg.Users == nil {
		return nil, errors.New("authflow: Config.Users is required")
	}
	if cfg.TOTP != nil && cfg.Issuer == "" {
		return nil, errors.New("authflow: Config.Issuer is required when TOTP is enabled")
	}
	if cfg.Sealer == nil {
		cfg.Sealer = secretbox.Plain{}
	}
	if cfg.Limiter == nil {
		cfg.Limiter = ratelimit.NewWindow(time.Minute, 10)
	}
	if cfg.PendingTTL <= 0 {
		cfg.PendingTTL = intents.DefaultTTL
	}
	if cfg.MaxAttempts <= 0 {
		cfg.MaxAttempts = 5
	}
	if cfg.RecoveryCodes <= 0 {
		cfg.RecoveryCodes = recovery.DefaultCount
	}
	return &Flow{cfg: cfg, pending: intents.NewStore[pendingLogin](cfg.PendingTTL)}, nil
}

func (f *Flow) now() time.Time {
	if f.cfg.Now != nil {
		return f.cfg.Now()
	}
	return time.Now()
}

func (f *Flow) audit(ctx context.Context, action, actor, ip, detail string) {
	if f.cfg.Audit != nil {
		f.cfg.Audit(ctx, Event{Action: action, Actor: actor, IP: ip, Detail: detail})
	}
}

// IPKey and UserKey are the limiter keys the flow charges. They are
// exported so a host can share ONE failure budget between the flow and its
// own authentication surfaces (a token endpoint, an API key check): pass
// the same ratelimit.FailureLimiter and address it with these, instead of
// keeping a second counter that an attacker can alternate against — or
// guessing at the key format, which is exactly the coupling that breaks on
// a module bump.
func IPKey(ip string) string { return "ip:" + ip }

// UserKey is the LimitByUser counterpart of IPKey.
func UserKey(username string) string { return "user:" + username }

// limitKey picks what the limiter protects: the client IP (default) or the
// account under attack (LimitByUser).
func (f *Flow) limitKey(username, ip string) string {
	if f.cfg.LimitByUser && username != "" {
		return UserKey(username)
	}
	return IPKey(ip)
}

// fail charges the limiter and audits the lockout transition exactly once.
func (f *Flow) fail(ctx context.Context, username, ip, reason string) {
	actor := "user:?"
	if username != "" {
		actor = "user:" + username
	}
	f.audit(ctx, "auth.login_failed", actor, ip, reason)
	if f.cfg.Limiter.Fail(f.limitKey(username, ip)) {
		f.audit(ctx, "auth.lockout", actor, ip, "failure limit reached")
	}
}

func (f *Flow) requires2FA(u User) bool {
	switch f.cfg.Policy {
	case RequireAll:
		return true
	case RequireAdmins:
		return u.Admin
	default:
		return false
	}
}

// aad binds a sealed TOTP seed to its user row.
func (f *Flow) aad(userID string) []byte { return secretbox.AAD("user-totp", userID) }

// UserFactors reads the factors a user holds. A storage error is returned,
// not swallowed: guessing "no factor" would let a 2FA user past their
// second factor.
func (f *Flow) UserFactors(ctx context.Context, userID string) (Factors, error) {
	var out Factors
	if f.cfg.TOTP != nil {
		cred, ok, err := f.cfg.TOTP.TOTP(ctx, userID)
		if err != nil {
			return Factors{}, storageError{cause: err}
		}
		out.TOTP = ok && cred.Confirmed
	}
	if f.cfg.Recovery != nil {
		left, err := f.cfg.Recovery.CountRecoveryCodes(ctx, userID)
		if err != nil {
			return Factors{}, storageError{cause: err}
		}
		out.Recovery = left > 0
	}
	regular, hardware, err := f.cfg.FactorInventory.EnrolledKeys(ctx, userID)
	if err != nil {
		return Factors{}, storageError{cause: err}
	}
	passkeysAvailable := f.cfg.Passkeys != nil
	hardwareAvailable := passkeysAvailable
	out.Passkeys = (regular && passkeysAvailable) || (hardware && hardwareAvailable)
	out.Unavailable = (regular && !passkeysAvailable) || (hardware && !hardwareAvailable)
	return out, nil
}

// PasswordLogin is the first factor: verify the password, then decide —
// complete the login, demand an enrolled factor, or force enrollment.
func (f *Flow) PasswordLogin(ctx context.Context, username, pw, ip string) (Step, error) {
	if wait, ok := f.cfg.Limiter.Allowed(f.limitKey(username, ip)); !ok {
		return Step{}, errThrottledFor(wait)
	}
	var (
		u   User
		phc string
		err error
	)
	if pr, ok := f.cfg.Users.(PasswordReader); ok {
		u, phc, err = pr.UserWithPasswordHash(ctx, username)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return Step{}, storageError{cause: err}
		}
	} else {
		u, err = f.cfg.Users.UserByName(ctx, username)
		if err == nil {
			phc, err = f.cfg.Users.PasswordHash(ctx, u.ID)
			if err != nil {
				return Step{}, storageError{cause: err}
			}
		}
	}
	if err != nil || u.Disabled {
		// Burn the same work as a real verification so timing does not
		// reveal whether the account exists.
		password.DummyVerify()
		f.fail(ctx, username, ip, "unknown or disabled user")
		return Step{}, errors.New("invalid credentials")
	}
	if phc == "" {
		password.DummyVerify()
		f.fail(ctx, username, ip, "no password set")
		return Step{}, errors.New("invalid credentials")
	}
	ok, needsRehash, err := password.Verify(phc, pw)
	if err != nil || !ok {
		f.fail(ctx, username, ip, "bad password")
		return Step{}, errors.New("invalid credentials")
	}
	if needsRehash {
		if rh, can := f.cfg.Users.(PasswordRehasher); can {
			if newPHC, err := password.Hash(pw); err == nil {
				_ = rh.SetPasswordHash(ctx, u.ID, newPHC)
			}
		}
	}
	return f.secondFactor(ctx, u, ip, "password")
}

// StartStepUp begins a second-factor challenge for an ALREADY-authenticated
// subject: the host proved the first factor its own way (an admin cookie, a
// WireGuard tunnel identity), and only the step-up is the flow's business.
// A user with no enrolled factor gets StepEnroll — trust-on-first-use, the
// meshwarden portal model; hosts that don't want TOFU check UserFactors
// before calling.
func (f *Flow) StartStepUp(ctx context.Context, userID, ip string) (Step, error) {
	u, err := f.cfg.Users.UserByID(ctx, userID)
	if err != nil || u.Disabled {
		return Step{}, errors.New("unknown or disabled user")
	}
	// Locked out means no challenge at all — checked before any state is
	// minted, like every other entry point.
	if wait, ok := f.cfg.Limiter.Allowed(f.limitKey(u.Name, ip)); !ok {
		return Step{}, errThrottledFor(wait)
	}
	return f.secondFactorAlways(ctx, u, ip, "stepup")
}

// secondFactor routes a proven first factor: complete, challenge, or enroll.
func (f *Flow) secondFactor(ctx context.Context, u User, ip, prefix string) (Step, error) {
	fac, err := f.UserFactors(ctx, u.ID)
	if err != nil {
		return Step{}, err
	}
	if fac.blocked() {
		return Step{}, ErrFactorUnavailable
	}
	if !fac.none() {
		return f.challengeStep(u, ip, prefix, fac), nil
	}
	if !f.requires2FA(u) {
		return f.complete(ctx, u, ip, prefix)
	}
	return f.enrollStep(ctx, u, ip, prefix)
}

// secondFactorAlways is secondFactor for callers that explicitly asked for
// a second factor: nothing enrolled means enrollment, not completion.
func (f *Flow) secondFactorAlways(ctx context.Context, u User, ip, prefix string) (Step, error) {
	fac, err := f.UserFactors(ctx, u.ID)
	if err != nil {
		return Step{}, err
	}
	if fac.blocked() {
		return Step{}, ErrFactorUnavailable
	}
	if !fac.none() {
		return f.challengeStep(u, ip, prefix, fac), nil
	}
	return f.enrollStep(ctx, u, ip, prefix)
}

func (f *Flow) challengeStep(u User, ip, prefix string, fac Factors) Step {
	tok := f.pending.Mint(pendingLogin{userID: u.ID, username: u.Name, ip: ip, prefix: prefix})
	return Step{Kind: StepSecondFactor, Handle: tok, Factors: fac}
}

// enrollStep stages a fresh seed in memory — nothing persists until the
// user proves possession — and hands back the enrollment step. Initiation
// is audited like the settings-page path: an attacker past the first
// factor who stages and abandons an enrollment must still leave an
// attributed trail.
func (f *Flow) enrollStep(ctx context.Context, u User, ip, prefix string) (Step, error) {
	if f.cfg.TOTP == nil {
		return Step{}, errors.New("2FA is required but no method is available; contact an administrator")
	}
	params := f.cfg.TOTPParams
	seed, err := totp.NewKey(params.Algorithm)
	if err != nil {
		return Step{}, err
	}
	tok := f.pending.Mint(pendingLogin{userID: u.ID, username: u.Name, ip: ip, prefix: prefix, enrollSeed: seed})
	f.audit(ctx, "auth.2fa_enroll_started", "user:"+u.Name, ip, "totp (forced)")
	return Step{
		Kind:      StepEnroll,
		Handle:    tok,
		EnrollURL: params.URL(f.cfg.Issuer, u.Name, seed),
		EnrollKey: totp.SecretKey(seed),
	}, nil
}

// complete finishes a login: the caller mints the session from the Step.
// Under ManualCommit the side effects (audit, limiter clear) wait for
// CommitLogin; otherwise they land here.
func (f *Flow) complete(ctx context.Context, u User, ip, method string) (Step, error) {
	step := Step{Kind: StepDone, User: u, Method: method}
	if !f.cfg.ManualCommit {
		f.CommitLogin(ctx, step, ip)
	}
	return step, nil
}

// CommitLogin applies a completed login's side effects: the auth.login
// audit event and the limiter clear. Hosts running with ManualCommit call
// it exactly once, after their own session commit is durable; a no-op for
// steps that aren't StepDone.
func (f *Flow) CommitLogin(ctx context.Context, step Step, ip string) {
	if step.Kind != StepDone {
		return
	}
	f.cfg.Limiter.OK(f.limitKey(step.User.Name, ip))
	f.audit(ctx, "auth.login", "user:"+step.User.Name, ip, step.Method)
}

// takePending consumes a pending handle. The rate limiter is checked first
// (via Peek): consuming and then refusing would spend the user's one-shot
// handle and force a restart just because their IP is throttled.
func (f *Flow) takePending(handle, ip string) (pendingLogin, error) {
	p, ok := f.pending.Peek(handle)
	if !ok {
		return pendingLogin{}, errors.New("this login expired; start again")
	}
	if wait, ok := f.cfg.Limiter.Allowed(f.limitKey(p.username, ip)); !ok {
		return pendingLogin{}, errThrottledFor(wait)
	}
	p, ok = f.pending.Consume(handle)
	if !ok {
		return pendingLogin{}, errors.New("this login expired; start again")
	}
	return p, nil
}

// retryPending re-mints a pending login after a rejected factor, preserving
// the payload so the user can try again without restarting — bounded by the
// attempt cap, the intent TTL, and the limiter.
func (f *Flow) retryPending(ctx context.Context, p pendingLogin, ip, reason string) (Step, error) {
	f.fail(ctx, p.username, ip, reason)
	p.attempts++
	if p.attempts >= f.cfg.MaxAttempts {
		return Step{}, errors.New("too many attempts; start again")
	}
	if p.enrollSeed != nil {
		return Step{
			Kind:      StepEnroll,
			Handle:    f.pending.Mint(p),
			EnrollURL: f.cfg.TOTPParams.URL(f.cfg.Issuer, p.username, p.enrollSeed),
			EnrollKey: totp.SecretKey(p.enrollSeed),
		}, errors.New(reason)
	}
	// Report the factors this user actually holds, so the retry lands on the
	// right step — a passkey-only user must not be sent back to a code box.
	// A storage error must not read as "no factors": drop the step instead
	// of re-minting one that advertises nothing. Mint only after the factor
	// read succeeds, or the error path would abandon a fresh pending entry
	// until its TTL.
	fac, err := f.UserFactors(ctx, p.userID)
	if err != nil {
		return Step{}, err
	}
	if fac.blocked() {
		return Step{}, ErrFactorUnavailable
	}
	return Step{Kind: StepSecondFactor, Handle: f.pending.Mint(p), Factors: fac}, errors.New(reason)
}

// pendingFactors rebuilds the challenge step for a pending login whose
// attempt could not even be evaluated (e.g. a code submitted by a user with
// no authenticator), so the handle survives and the user lands on a step
// they can actually complete. Not a rejected guess: the limiter is not
// charged, but the re-mint is still bounded by the attempt cap — otherwise
// a client could keep a proven handle alive indefinitely.
func (f *Flow) pendingFactors(ctx context.Context, p pendingLogin, msg string) (Step, error) {
	p.attempts++
	if p.attempts >= f.cfg.MaxAttempts {
		return Step{}, errors.New("too many attempts; start again")
	}
	f.audit(ctx, "auth.login_failed", "user:"+p.username, p.ip, msg)

	if p.enrollSeed != nil {
		return Step{
			Kind:      StepEnroll,
			Handle:    f.pending.Mint(p),
			EnrollURL: f.cfg.TOTPParams.URL(f.cfg.Issuer, p.username, p.enrollSeed),
			EnrollKey: totp.SecretKey(p.enrollSeed),
		}, errors.New(msg)
	}
	// A storage error is not "no factors": fail with the real reason rather
	// than misreporting a transient blip as the second factor being cleared.
	fac, err := f.UserFactors(ctx, p.userID)
	if err != nil {
		return Step{}, err
	}
	if fac.blocked() {
		return Step{}, ErrFactorUnavailable
	}
	if fac.none() {
		// The user's second factor was cleared on another device mid-login.
		// No second-factor step can be completed with this handle, so drop
		// it: the first-factor step decides afresh.
		return Step{}, errors.New("your second factor changed; sign in again")
	}
	return Step{Kind: StepSecondFactor, Handle: f.pending.Mint(p), Factors: fac}, errors.New(msg)
}

// VerifyTOTP completes a login with an authenticator code.
func (f *Flow) VerifyTOTP(ctx context.Context, handle, code, ip string) (Step, error) {
	if f.cfg.TOTP == nil {
		return Step{}, errors.New("TOTP is not enabled")
	}
	p, err := f.takePending(handle, ip)
	if err != nil {
		return Step{}, err
	}
	u, err := f.cfg.Users.UserByID(ctx, p.userID)
	if err != nil || u.Disabled {
		return Step{}, errors.New("this login expired; start again")
	}
	cred, ok, err := f.cfg.TOTP.TOTP(ctx, p.userID)
	if err == nil && (!ok || !cred.Confirmed) {
		// Nothing to verify against (a passkey-only user reached the code
		// step). Keep the login alive and send them to a step they can
		// finish, rather than spending their handle on an impossible check.
		return f.pendingFactors(ctx, p, "no authenticator is enrolled — use another factor")
	}
	if err != nil {
		return Step{}, storageError{cause: err}
	}
	seed, err := f.cfg.Sealer.Open(cred.Sealed, f.aad(p.userID))
	if err != nil {
		return Step{}, storageError{msg: "could not read the enrolled authenticator", cause: err}
	}
	step, ok := cred.Params.Verify(seed, code, f.now(), cred.LastStep)
	if !ok {
		return f.retryPending(ctx, p, ip, "bad code")
	}
	// Burn the step before completing: a replayed code loses the race.
	if err := f.cfg.TOTP.SetTOTPLastStep(ctx, p.userID, step); err != nil {
		return Step{}, storageError{cause: err}
	}
	return f.complete(ctx, u, ip, p.prefix+"+totp")
}

// VerifyRecovery completes a login with a single-use recovery code.
func (f *Flow) VerifyRecovery(ctx context.Context, handle, code, ip string) (Step, error) {
	if f.cfg.Recovery == nil {
		return Step{}, errors.New("recovery codes are not enabled")
	}
	p, err := f.takePending(handle, ip)
	if err != nil {
		return Step{}, err
	}
	u, err := f.cfg.Users.UserByID(ctx, p.userID)
	if err != nil || u.Disabled {
		return Step{}, errors.New("this login expired; start again")
	}
	used, err := f.cfg.Recovery.ConsumeRecoveryCode(ctx, p.userID, recovery.Hash(code))
	if err != nil {
		return Step{}, storageError{cause: err}
	}
	if !used {
		return f.retryPending(ctx, p, ip, "bad recovery code")
	}
	left, _ := f.cfg.Recovery.CountRecoveryCodes(ctx, p.userID)
	f.audit(ctx, "auth.recovery_used", "user:"+u.Name, ip, fmt.Sprintf("%d codes left", left))
	return f.complete(ctx, u, ip, p.prefix+"+recovery")
}

// ConfirmEnroll finishes forced enrollment: the code proves the user holds
// the staged seed, which is then sealed, persisted and confirmed. The
// returned recovery codes are displayed once and never stored in plaintext.
func (f *Flow) ConfirmEnroll(ctx context.Context, handle, code, ip string) (Step, []string, error) {
	p, err := f.takePending(handle, ip)
	if err != nil {
		return Step{}, nil, err
	}
	if p.enrollSeed == nil {
		return Step{}, nil, errors.New("this login expired; start again")
	}
	u, err := f.cfg.Users.UserByID(ctx, p.userID)
	if err != nil || u.Disabled {
		return Step{}, nil, errors.New("this login expired; start again")
	}
	step, ok := f.cfg.TOTPParams.Verify(p.enrollSeed, code, f.now(), 0)
	if !ok {
		res, err := f.retryPending(ctx, p, ip, "bad code")
		return res, nil, err
	}
	sealed, err := f.cfg.Sealer.Seal(p.enrollSeed, f.aad(p.userID))
	if err != nil {
		return Step{}, nil, storageError{msg: "could not store the authenticator", cause: err}
	}
	if err := f.cfg.TOTP.SetTOTP(ctx, p.userID, TOTPCredential{
		Sealed: sealed, Params: f.cfg.TOTPParams, Confirmed: true, LastStep: step,
	}); err != nil {
		return Step{}, nil, storageError{cause: err}
	}

	var codes []string
	if f.cfg.Recovery != nil {
		var hashes []string
		codes, hashes, err = recovery.New(f.cfg.RecoveryCodes)
		if err != nil {
			return Step{}, nil, err
		}
		if err := f.cfg.Recovery.ReplaceRecoveryCodes(ctx, p.userID, hashes); err != nil {
			return Step{}, nil, storageError{cause: err}
		}
	}
	f.audit(ctx, "auth.2fa_enrolled", "user:"+u.Name, ip, "totp (forced)")

	res, err := f.complete(ctx, u, ip, p.prefix+"+totp-enroll")
	return res, codes, err
}
