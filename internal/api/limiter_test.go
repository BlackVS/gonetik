package api

import (
	"context"
	"testing"

	"github.com/BlackVS/gonetik/internal/authflow"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

// TestOneFailureBudgetAcrossLoginSurfaces: gonetik has two unauthenticated
// login doors — the token endpoint and the user password form — and they
// share ONE per-IP failure budget. Two separate counters (the shape the
// authflow adoption briefly had) would let an attacker alternate between
// the doors and get 2 x loginBurst guesses per window, and would let
// failures at one door go unnoticed by the other.
func TestOneFailureBudgetAcrossLoginSurfaces(t *testing.T) {
	s, ws, _ := twoFactorServer(t, "off")
	ctx := context.Background()
	seedUser(t, s, "alice", "hunter2hunter2", "admin")

	const ip = "7.7.7.7"

	// Spend half the budget on bad PASSWORDS (the flow's surface)...
	for range loginBurst / 2 {
		if _, err := ws.LoginPassword(ctx, "alice", "wrong-password", ip); err == nil {
			t.Fatal("a bad password was accepted")
		}
	}
	// ...and the other half on bad TOKENS (session.go's surface).
	for range loginBurst - loginBurst/2 {
		if _, err := ws.Login(ctx, "gntk_not-a-real-token", ip); err == nil {
			t.Fatal("a bad token was accepted")
		}
	}

	// The budget is now spent — as seen from BOTH doors, with the correct
	// credentials. A separate counter per surface would still allow these.
	if _, err := ws.LoginPassword(ctx, "alice", "hunter2hunter2", ip); err == nil {
		t.Fatal("password login allowed after the shared budget was exhausted — the two surfaces do not share a counter")
	}
	if _, err := ws.Login(ctx, "gntk_still-wrong", ip); err == nil {
		t.Fatal("token login allowed after the shared budget was exhausted")
	}
	if _, ok := s.limiter().Allowed(authflow.IPKey(ip)); ok {
		t.Fatal("the limiter does not consider the shared key exhausted")
	}

	// Another IP is unaffected: the budget is per client, not global.
	if _, ok := s.limiter().Allowed(authflow.IPKey("8.8.8.8")); !ok {
		t.Fatal("an unrelated IP was throttled")
	}
}

// The lockout transition must be audited exactly once even when the failure
// that trips it lands at the TOKEN door. Window.Fail returns true only on
// the burst-th failure; the token path used to discard that bool, so a
// lockout tripped there produced no auth.lockout row for monitoring.
func TestTokenDoorAuditsTheLockout(t *testing.T) {
	s, ws, _ := twoFactorServer(t, "off")
	ctx := context.Background()
	seedUser(t, s, "peggy", "hunter2hunter2", "read")
	const ip = "5.5.5.5"

	// burst-1 failures at the password door (none of these trips the window).
	for range loginBurst - 1 {
		if _, err := ws.LoginPassword(ctx, "peggy", "wrong", ip); err == nil {
			t.Fatal("a bad password was accepted")
		}
	}
	// The burst-th failure lands at the token door and trips the shared window.
	if _, err := ws.Login(ctx, "gntk_bad-token", ip); err == nil {
		t.Fatal("a bad token was accepted")
	}
	entries, err := s.Store.ListAudit(ctx, sqlite.AuditFilter{Action: "auth.lockout"})
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) == 0 {
		t.Fatal("lockout tripped at the token door but no auth.lockout audit was written")
	}
}

// A successful login must NOT wipe the IP's failure history: the limiter is
// keyed by client IP, and an attacker holding any one valid credential on
// that IP (their own account, a read-scope token) would otherwise reset the
// brute-force budget at will. ipLimiter's no-op OK is what prevents it.
func TestSuccessDoesNotClearTheSharedBudget(t *testing.T) {
	s, ws, _ := twoFactorServer(t, "off")
	ctx := context.Background()
	seedUser(t, s, "mallory", "hunter2hunter2", "read")

	const ip = "6.6.6.6"
	for range loginBurst - 1 {
		if _, err := ws.LoginPassword(ctx, "mallory", "wrong", ip); err == nil {
			t.Fatal("a bad password was accepted")
		}
	}
	// The attacker logs into their OWN account from the same IP.
	if _, err := ws.LoginPassword(ctx, "mallory", "hunter2hunter2", ip); err != nil {
		t.Fatalf("a valid login failed: %v", err)
	}
	// One more failure must still exhaust the budget — the success cannot
	// have laundered the counter.
	if _, err := ws.LoginPassword(ctx, "mallory", "wrong", ip); err == nil {
		t.Fatal("a bad password was accepted")
	}
	if _, ok := s.limiter().Allowed(authflow.IPKey(ip)); ok {
		t.Fatal("a successful login cleared the IP's failure budget")
	}
}
