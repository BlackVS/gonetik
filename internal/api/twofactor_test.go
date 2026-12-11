package api

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/secret"

	"github.com/BlackVS/gonetik/deps/gosec2fa/recovery"
	"github.com/BlackVS/gonetik/deps/gosec2fa/totp"
)

// twoFactorServer is a test server with a secret box and a frozen clock.
func twoFactorServer(t *testing.T, require2FA string) (*Server, webSessions, time.Time) {
	t.Helper()
	s, _ := newTestServer(t)
	box, err := secret.LoadOrCreate(filepath.Join(t.TempDir(), "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	frozen := time.Unix(1_700_000_000, 0)
	s.Box = box
	s.Require2FA = require2FA
	s.Now = func() time.Time { return frozen }
	return s, webSessions{s}, frozen
}

// enrollTOTP seals a confirmed seed for a user, as if enrollment had run.
func enrollTOTP(t *testing.T, s *Server, userID int64) []byte {
	t.Helper()
	ctx := context.Background()
	seed, err := totp.NewSeed()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := s.Box.Seal(seed, secret.UserTOTPAAD(userID))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Store.SetUserTOTP(ctx, userID, sealed); err != nil {
		t.Fatal(err)
	}
	if err := s.Store.ConfirmUserTOTP(ctx, userID); err != nil {
		t.Fatal(err)
	}
	return seed
}

// TestTOTPLoginFlow: password yields a pending handle, the right code
// completes the login, and the code cannot be replayed.
func TestTOTPLoginFlow(t *testing.T) {
	s, ws, frozen := twoFactorServer(t, "off")
	ctx := context.Background()
	seedUser(t, s, "alice", "hunter2hunter2", "admin")
	u, err := s.Store.UserByName(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	seed := enrollTOTP(t, s, u.ID)

	res, err := ws.LoginPassword(ctx, "alice", "hunter2hunter2", "1.1.1.1")
	if err != nil {
		t.Fatal(err)
	}
	if res.Cookie != nil {
		t.Fatal("password alone completed a login for a 2FA-enrolled user")
	}
	if res.Pending == "" || !res.TOTP {
		t.Fatalf("no TOTP challenge: %+v", res)
	}

	code := totp.Code(seed, totp.Step(frozen))
	done, err := ws.VerifyTOTP(ctx, res.Pending, code, "1.1.1.1")
	if err != nil {
		t.Fatal(err)
	}
	if done.Cookie == nil {
		t.Fatal("correct code did not complete the login")
	}
	sess, ok := ws.Resolve(requestWith(done.Cookie))
	if !ok || sess.User != "alice" {
		t.Fatalf("resolve after 2FA: ok=%v sess=%+v", ok, sess)
	}

	// Replay: the same code on a fresh pending login must be refused.
	res2, err := ws.LoginPassword(ctx, "alice", "hunter2hunter2", "1.1.1.1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ws.VerifyTOTP(ctx, res2.Pending, code, "1.1.1.1"); err == nil {
		t.Fatal("replayed TOTP code accepted")
	}
}

// TestTOTPWrongCodeThenRight: a wrong code re-mints the pending handle so
// the user can retry without restarting the login.
func TestTOTPWrongCodeThenRight(t *testing.T) {
	s, ws, frozen := twoFactorServer(t, "off")
	ctx := context.Background()
	seedUser(t, s, "bob", "hunter2hunter2", "read")
	u, _ := s.Store.UserByName(ctx, "bob")
	seed := enrollTOTP(t, s, u.ID)

	res, _ := ws.LoginPassword(ctx, "bob", "hunter2hunter2", "2.2.2.2")
	bad, err := ws.VerifyTOTP(ctx, res.Pending, "000000", "2.2.2.2")
	if err == nil {
		t.Fatal("wrong code accepted")
	}
	if bad.Pending == "" {
		t.Fatal("wrong code did not re-mint the pending login")
	}
	// The original handle is spent (one-shot); the new one works.
	if _, err := ws.VerifyTOTP(ctx, res.Pending, totp.Code(seed, totp.Step(frozen)), "2.2.2.2"); err == nil {
		t.Fatal("consumed pending handle still usable")
	}
	done, err := ws.VerifyTOTP(ctx, bad.Pending, totp.Code(seed, totp.Step(frozen)), "2.2.2.2")
	if err != nil || done.Cookie == nil {
		t.Fatalf("retry with the right code failed: %v", err)
	}
}

// TestRecoveryCodeSingleUse: a recovery code logs in exactly once.
func TestRecoveryCodeSingleUse(t *testing.T) {
	s, ws, _ := twoFactorServer(t, "off")
	ctx := context.Background()
	seedUser(t, s, "carol", "hunter2hunter2", "admin")
	u, _ := s.Store.UserByName(ctx, "carol")
	enrollTOTP(t, s, u.ID)

	codes, hashes, err := recovery.New(0)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Store.ReplaceRecoveryCodes(ctx, u.ID, hashes); err != nil {
		t.Fatal(err)
	}

	res, _ := ws.LoginPassword(ctx, "carol", "hunter2hunter2", "3.3.3.3")
	done, err := ws.VerifyRecovery(ctx, res.Pending, codes[0], "3.3.3.3")
	if err != nil || done.Cookie == nil {
		t.Fatalf("recovery code rejected: %v", err)
	}
	left, _ := s.Store.CountRecoveryCodes(ctx, u.ID)
	if left != recoveryCodeCount-1 {
		t.Fatalf("codes left = %d, want %d", left, recoveryCodeCount-1)
	}

	res2, _ := ws.LoginPassword(ctx, "carol", "hunter2hunter2", "3.3.3.3")
	if _, err := ws.VerifyRecovery(ctx, res2.Pending, codes[0], "3.3.3.3"); err == nil {
		t.Fatal("recovery code reused")
	}
}

// TestEnforcementMatrix: require_2fa decides who must enroll.
func TestEnforcementMatrix(t *testing.T) {
	cases := []struct {
		mode, role string
		mustEnroll bool
	}{
		{"off", "admin", false},
		{"off", "read", false},
		{"admins", "admin", true},
		{"admins", "read", false},
		{"all", "admin", true},
		{"all", "read", true},
	}
	for _, c := range cases {
		s, ws, _ := twoFactorServer(t, c.mode)
		ctx := context.Background()
		seedUser(t, s, "u", "hunter2hunter2", c.role)
		res, err := ws.LoginPassword(ctx, "u", "hunter2hunter2", "4.4.4.4")
		if err != nil {
			t.Fatalf("%s/%s: %v", c.mode, c.role, err)
		}
		if c.mustEnroll {
			if !res.MustEnroll || res.Pending == "" || res.EnrollURL == "" || res.Cookie != nil {
				t.Fatalf("%s/%s: expected forced enrollment, got %+v", c.mode, c.role, res)
			}
		} else if res.Cookie == nil {
			t.Fatalf("%s/%s: expected immediate login, got %+v", c.mode, c.role, res)
		}
	}
}

// TestForcedEnrollmentCompletes: confirming the staged seed persists it,
// issues recovery codes, and logs the user in.
func TestForcedEnrollmentCompletes(t *testing.T) {
	s, ws, frozen := twoFactorServer(t, "all")
	ctx := context.Background()
	seedUser(t, s, "dave", "hunter2hunter2", "read")
	u, _ := s.Store.UserByName(ctx, "dave")

	res, err := ws.LoginPassword(ctx, "dave", "hunter2hunter2", "5.5.5.5")
	if err != nil {
		t.Fatal(err)
	}
	if !res.MustEnroll || res.EnrollKey == "" {
		t.Fatalf("no enrollment challenge: %+v", res)
	}
	// Nothing is persisted until the user proves possession.
	if _, confirmed, _, _ := s.Store.UserTOTP(ctx, u.ID); confirmed {
		t.Fatal("seed confirmed before the user proved possession")
	}

	seed, err := totp.ParseSecretKey(res.EnrollKey)
	if err != nil {
		t.Fatal(err)
	}
	done, codes, err := ws.ConfirmEnroll(ctx, res.Pending, totp.Code(seed, totp.Step(frozen)), "5.5.5.5")
	if err != nil {
		t.Fatal(err)
	}
	if done.Cookie == nil {
		t.Fatal("enrollment did not complete the login")
	}
	if len(codes) != 10 { // the literal, not a shared const: policy drift must fail here
		t.Fatalf("got %d recovery codes, want 10", len(codes))
	}
	if _, confirmed, _, _ := s.Store.UserTOTP(ctx, u.ID); !confirmed {
		t.Fatal("seed not confirmed after enrollment")
	}

	// The next login now demands the enrolled factor.
	next, _ := ws.LoginPassword(ctx, "dave", "hunter2hunter2", "5.5.5.5")
	if !next.TOTP || next.Cookie != nil {
		t.Fatalf("enrolled user was not challenged: %+v", next)
	}
}

// TestClearedFactorMidLoginRestartsAtPassword: 2FA cleared on another device
// while a login is half-finished leaves a pending handle whose user now holds
// no factor at all. The flow must drop the handle and restart at the password
// step — a result with no factor and no enrollment would land on the code step,
// the very screen the user cannot complete, and loop there forever.
func TestClearedFactorMidLoginRestartsAtPassword(t *testing.T) {
	s, ws, _ := twoFactorServer(t, "off")
	ctx := context.Background()
	seedUser(t, s, "hank", "hunter2hunter2", "read")
	u, _ := s.Store.UserByName(ctx, "hank")
	enrollTOTP(t, s, u.ID)

	res, err := ws.LoginPassword(ctx, "hank", "hunter2hunter2", "9.9.9.9")
	if err != nil {
		t.Fatal(err)
	}
	if res.Pending == "" {
		t.Fatalf("no pending challenge: %+v", res)
	}
	// The factor is cleared from another device (CLI reset-2fa) mid-login.
	if err := s.Store.ClearUserTOTP(ctx, u.ID); err != nil {
		t.Fatal(err)
	}

	again, err := ws.VerifyTOTP(ctx, res.Pending, "123456", "9.9.9.9")
	if err == nil {
		t.Fatal("a code was accepted for a user with no authenticator")
	}
	if again.Pending != "" {
		t.Fatalf("a handle with no completable factor survived: %+v — "+
			"finishLoginErr sends this to the code step, which loops forever", again)
	}
	if again.MustEnroll || again.TOTP || again.Passkeys {
		t.Fatalf("no factor exists, but a factor step was offered: %+v", again)
	}
}

// TestThrottledRetryKeepsPending: an IP that is rate-limited must not have
// its half-finished login consumed.
func TestThrottledRetryKeepsPending(t *testing.T) {
	s, ws, frozen := twoFactorServer(t, "off")
	ctx := context.Background()
	seedUser(t, s, "grace", "hunter2hunter2", "read")
	u, _ := s.Store.UserByName(ctx, "grace")
	seed := enrollTOTP(t, s, u.ID)

	res, err := ws.LoginPassword(ctx, "grace", "hunter2hunter2", "8.8.8.8")
	if err != nil {
		t.Fatal(err)
	}
	// Throttle the IP from elsewhere (a different account under attack):
	// bad-password attempts charge the flow's limiter through the real path.
	for range loginBurst {
		_, _ = ws.LoginPassword(ctx, "grace", "wrong-password", "8.8.8.8")
	}
	if _, err := ws.VerifyTOTP(ctx, res.Pending, totp.Code(seed, totp.Step(frozen)), "8.8.8.8"); err == nil {
		t.Fatal("throttled attempt was accepted")
	}
	// The handle must have survived: once the window passes, it still works.
	s.Limiter.(ipLimiter).Now = func() time.Time { return time.Now().Add(2 * loginWindow) }
	done, err := ws.VerifyTOTP(ctx, res.Pending, totp.Code(seed, totp.Step(frozen)), "8.8.8.8")
	if err != nil || done.Cookie == nil {
		t.Fatalf("pending login was consumed by the throttled attempt: %v", err)
	}
}

// TestSuccessDoesNotResetIPBudget: a successful login must not wipe the
// per-IP failure budget, or an attacker with any valid account resets the
// brute-force counter for the whole source IP at will.
func TestSuccessDoesNotResetIPBudget(t *testing.T) {
	s, ws, _ := twoFactorServer(t, "off")
	ctx := context.Background()
	seedUser(t, s, "grace", "hunter2hunter2", "read") // no 2FA: password completes
	const ip = "9.9.9.9"

	// One guess short of the limit.
	for range loginBurst - 1 {
		_, _ = ws.LoginPassword(ctx, "grace", "wrong-password", ip)
	}
	// A genuine success from the same IP: the old code called Limiter.OK here
	// and zeroed the counter; ipLimiter.OK is a no-op.
	if done, err := ws.LoginPassword(ctx, "grace", "hunter2hunter2", ip); err != nil || done.Cookie == nil {
		t.Fatalf("valid login rejected: %v", err)
	}
	// The budget must survive the success: one more failure trips the limit,
	// and the next attempt is throttled.
	_, _ = ws.LoginPassword(ctx, "grace", "wrong-password", ip)
	if _, err := ws.LoginPassword(ctx, "grace", "wrong-password", ip); err == nil {
		t.Fatal("per-IP budget was reset by a successful login; attacker is never throttled")
	}
}

// TestIPExternalURLKeepsPasswordLogin: an IP api.external_url makes passkeys
// unavailable (RPIDs cannot be IPs) but must not take the whole login surface
// down — password/TOTP logins still work, exactly as before the flow owned
// the passkey manager.
func TestIPExternalURLKeepsPasswordLogin(t *testing.T) {
	s, ws, _ := twoFactorServer(t, "off")
	s.ExternalURL = "https://192.168.5.5:9443"
	ctx := context.Background()
	seedUser(t, s, "heidi", "hunter2hunter2", "read")

	if done, err := ws.LoginPassword(ctx, "heidi", "hunter2hunter2", "1.2.3.4"); err != nil || done.Cookie == nil {
		t.Fatalf("password login broke under an IP external_url: %v", err)
	}
	// Passkeys are cleanly unavailable, not a panic or a 500.
	if _, _, err := ws.BeginPasskeyRegistration(ctx, 1); err == nil {
		t.Fatal("passkey registration should be refused when external_url is an IP")
	}
}

// TestResetClears2FA: the CLI escape hatch drops the factor and its codes.
func TestResetClears2FA(t *testing.T) {
	s, ws, _ := twoFactorServer(t, "off")
	ctx := context.Background()
	seedUser(t, s, "erin", "hunter2hunter2", "admin")
	u, _ := s.Store.UserByName(ctx, "erin")
	enrollTOTP(t, s, u.ID)
	_, hashes, _ := recovery.New(0)
	_ = s.Store.ReplaceRecoveryCodes(ctx, u.ID, hashes)

	if err := s.Store.ClearUserTOTP(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, confirmed, _, _ := s.Store.UserTOTP(ctx, u.ID); confirmed {
		t.Fatal("TOTP still confirmed after reset")
	}
	if n, _ := s.Store.CountRecoveryCodes(ctx, u.ID); n != 0 {
		t.Fatalf("%d recovery codes survived the reset", n)
	}
	res, err := ws.LoginPassword(ctx, "erin", "hunter2hunter2", "6.6.6.6")
	if err != nil || res.Cookie == nil {
		t.Fatalf("password login after reset failed: %v", err)
	}
}
