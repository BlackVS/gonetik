package api

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/BlackVS/gonetik/deps/gosec2fa/totp"

	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/BlackVS/gonetik/internal/webui"
)

// lastAuditIP returns the ip recorded on the newest audit entry for action.
// The account methods exist to attribute these events to a client address —
// the ip has to land in the trail, not just in the signatures.
func lastAuditIP(t *testing.T, ctx context.Context, s *Server, action string) string {
	t.Helper()
	entries, err := s.Store.ListAudit(ctx, sqlite.AuditFilter{Action: action})
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) == 0 {
		t.Fatalf("no %s audit entry", action)
	}
	var d struct {
		IP string `json:"ip"`
	}
	if err := json.Unmarshal([]byte(entries[0].Detail), &d); err != nil {
		t.Fatalf("%s detail: %v", action, err)
	}
	return d.IP
}

// The account page's 2FA actions run through the same gosec2fa flow as the
// login path. The webui tests assert the page's rendering and guardrails
// against a fake; this exercises the PRODUCTION wiring (webSessions ->
// authflow.Flow -> sqlite) end to end.
func TestAccountEnrollmentThroughTheFlow(t *testing.T) {
	s, ws, frozen := twoFactorServer(t, "off")
	ctx := context.Background()
	seedUser(t, s, "nina", "hunter2hunter2", "read")
	u, err := s.Store.UserByName(ctx, "nina")
	if err != nil {
		t.Fatal(err)
	}
	const clientIP = "203.0.113.9" // must reach every audit event below

	// Nothing enrolled yet.
	if enrolled, err := ws.TOTPEnrolled(ctx, u.ID); err != nil || enrolled {
		t.Fatalf("TOTPEnrolled = %v, %v; want false", enrolled, err)
	}

	// Stage an authenticator: sealed and unconfirmed, so it grants nothing.
	key, otpauthURL, err := ws.StartTOTPEnroll(ctx, u.ID, clientIP)
	if err != nil {
		t.Fatal(err)
	}
	if key == "" || otpauthURL == "" {
		t.Fatal("no enrollment material")
	}
	// Initiation is audited, with the caller's address: an enrollment staged
	// from a hijacked session leaves a trail even if never confirmed.
	if ip := lastAuditIP(t, ctx, s, "auth.2fa_enroll_started"); ip != clientIP {
		t.Fatalf("2fa_enroll_started ip = %q, want %q", ip, clientIP)
	}
	if enrolled, _ := ws.TOTPEnrolled(ctx, u.ID); enrolled {
		t.Fatal("an unconfirmed enrollment counts as a factor")
	}
	sealed, confirmed, _, err := s.Store.UserTOTP(ctx, u.ID)
	if err != nil || len(sealed) == 0 || confirmed {
		t.Fatalf("staged seed: sealed=%d confirmed=%v err=%v", len(sealed), confirmed, err)
	}

	// A wrong code does not confirm it.
	if _, err := ws.ConfirmTOTPEnroll(ctx, u.ID, "000000", clientIP); err == nil {
		t.Fatal("a wrong code confirmed the enrollment")
	}

	// The right code confirms it and mints gonetik's recovery sheet.
	seed, err := totp.ParseSecretKey(key)
	if err != nil {
		t.Fatal(err)
	}
	codes, err := ws.ConfirmTOTPEnroll(ctx, u.ID, totp.Code(seed, totp.Step(frozen)), clientIP)
	if err != nil {
		t.Fatal(err)
	}
	if len(codes) != recoveryCodeCount {
		t.Fatalf("got %d recovery codes, want %d", len(codes), recoveryCodeCount)
	}
	if ip := lastAuditIP(t, ctx, s, "auth.2fa_enrolled"); ip != clientIP {
		t.Fatalf("2fa_enrolled ip = %q, want %q", ip, clientIP)
	}
	if enrolled, _ := ws.TOTPEnrolled(ctx, u.ID); !enrolled {
		t.Fatal("confirmed authenticator not reported as enrolled")
	}

	// Re-enrolling over a live factor is refused with the UI's sentinel — a
	// stray re-submit must never reset a working second factor.
	if _, _, err := ws.StartTOTPEnroll(ctx, u.ID, clientIP); !errors.Is(err, webui.ErrAlreadyEnrolled) {
		t.Fatalf("re-enroll: %v, want webui.ErrAlreadyEnrolled", err)
	}

	// Regenerating replaces the sheet.
	fresh, err := ws.RegenerateRecovery(ctx, u.ID, clientIP)
	if err != nil || len(fresh) != recoveryCodeCount {
		t.Fatalf("regenerate: %d codes, %v", len(fresh), err)
	}
	if n, _ := s.Store.CountRecoveryCodes(ctx, u.ID); n != recoveryCodeCount {
		t.Fatalf("stored recovery codes = %d", n)
	}
	if ip := lastAuditIP(t, ctx, s, "auth.recovery_regenerated"); ip != clientIP {
		t.Fatalf("recovery_regenerated ip = %q, want %q", ip, clientIP)
	}

	// Disabling drops the factor and its codes.
	if err := ws.DisableTOTP(ctx, u.ID, clientIP); err != nil {
		t.Fatal(err)
	}
	if ip := lastAuditIP(t, ctx, s, "auth.2fa_disabled"); ip != clientIP {
		t.Fatalf("2fa_disabled ip = %q, want %q", ip, clientIP)
	}
	if enrolled, _ := ws.TOTPEnrolled(ctx, u.ID); enrolled {
		t.Fatal("factor survived the disable")
	}
	if n, _ := s.Store.CountRecoveryCodes(ctx, u.ID); n != 0 {
		t.Fatalf("%d recovery codes survived the disable", n)
	}
}
