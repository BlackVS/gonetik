package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	passwd "github.com/BlackVS/gonetik/deps/gosec2fa/password"
)

func seedUser(t *testing.T, s *Server, name, password, role string) {
	t.Helper()
	phc, err := passwd.Hash(password)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Store.CreateUser(context.Background(), name, phc, role); err != nil {
		t.Fatal(err)
	}
}

func requestWith(cookie *http.Cookie) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/ui/", nil)
	r.AddCookie(cookie)
	return r
}

// TestPasswordLoginAndEpochInvalidation: a password login mints a working
// user session, and CLI-style user changes (disable, set-password) kill it
// on the next resolve despite the sliding TTL.
func TestPasswordLoginAndEpochInvalidation(t *testing.T) {
	s, st := newTestServer(t)
	seedUser(t, s, "alice", "hunter2hunter2", "admin")
	ws := webSessions{s}
	ctx := context.Background()

	if _, err := ws.LoginPassword(ctx, "alice", "wrong", "1.2.3.4"); err == nil {
		t.Fatal("wrong password accepted")
	}
	if _, err := ws.LoginPassword(ctx, "nobody", "whatever", "1.2.3.4"); err == nil {
		t.Fatal("unknown user accepted")
	}

	res, err := ws.LoginPassword(ctx, "alice", "hunter2hunter2", "1.2.3.4")
	if err != nil {
		t.Fatal(err)
	}
	if res.Cookie == nil {
		t.Fatal("no cookie from completed login")
	}
	sess, ok := ws.Resolve(requestWith(res.Cookie))
	if !ok || sess.Actor != "user:alice" || sess.User != "alice" || !sess.IsAdmin() {
		t.Fatalf("resolve: ok=%v sess=%+v", ok, sess)
	}

	if err := st.SetUserDisabled(ctx, "alice", true); err != nil {
		t.Fatal(err)
	}
	if _, ok := ws.Resolve(requestWith(res.Cookie)); ok {
		t.Fatal("disabled user's session survived")
	}

	// Re-enable and log in again; a password change must also invalidate.
	if err := st.SetUserDisabled(ctx, "alice", false); err != nil {
		t.Fatal(err)
	}
	res, err = ws.LoginPassword(ctx, "alice", "hunter2hunter2", "1.2.3.4")
	if err != nil {
		t.Fatal(err)
	}
	phc, _ := passwd.Hash("new-password-123")
	if err := st.SetUserPassword(ctx, "alice", phc); err != nil {
		t.Fatal(err)
	}
	if _, ok := ws.Resolve(requestWith(res.Cookie)); ok {
		t.Fatal("session survived a password change")
	}
}

// TestLoginRateLimitCoversPasswords: repeated failures throttle the IP.
func TestLoginRateLimitCoversPasswords(t *testing.T) {
	s, _ := newTestServer(t)
	seedUser(t, s, "bob", "correct-password", "read")
	ws := webSessions{s}
	ctx := context.Background()

	for range loginBurst {
		_, _ = ws.LoginPassword(ctx, "bob", "wrong", "9.9.9.9")
	}
	if _, err := ws.LoginPassword(ctx, "bob", "correct-password", "9.9.9.9"); err == nil {
		t.Fatal("rate limiter did not engage after repeated failures")
	}
	// A different IP is unaffected.
	if _, err := ws.LoginPassword(ctx, "bob", "correct-password", "9.9.9.8"); err != nil {
		t.Fatalf("unrelated IP throttled: %v", err)
	}
}
