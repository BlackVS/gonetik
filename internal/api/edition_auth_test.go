package api

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/authflow"
	"github.com/BlackVS/gonetik/internal/capability"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/BlackVS/gonetik/deps/gosec2fa/recovery"
	"github.com/BlackVS/gonetik/deps/gosec2fa/totp"
)

func TestRetainedKeysByOrigin(t *testing.T) {
	for _, tc := range []struct {
		name, url  string
		ip, absent bool
	}{
		{"hostname", "https://fleet.example.net", false, false},
		{"localhost", "", false, false},
		{"ipv4", "https://192.0.2.1:8443", true, false},
		{"ipv6", "https://[2001:db8::1]:9443", true, false},
		{"missing", "https://fleet.example.net", false, true},
		{"both", "https://192.0.2.1", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			s, ws, now := twoFactorServer(t, "off")
			s.ExternalURL = tc.url
			if tc.absent {
				s.PasskeyFactory = nil
			}
			absent := s.PasskeyFactory == nil
			const ip = "192.0.2.10"
			seedUser(t, s, "alice", "hunter2hunter2", "admin")
			u, err := s.Store.UserByName(ctx, "alice")
			if err != nil {
				t.Fatal(err)
			}
			for i, hardware := range []bool{false, true} {
				if _, err := s.Store.AddPasskey(ctx, sqlite.Passkey{UserID: u.ID, CredentialID: []byte{byte(i + 1)}, PublicKey: []byte("fixture"), SecondFactorOnly: hardware}); err != nil {
					t.Fatal(err)
				}
			}
			login := func() (string, error) {
				res, err := ws.LoginPassword(ctx, "alice", "hunter2hunter2", ip)
				if res.Cookie != nil || res.MustEnroll {
					t.Fatal("bypassed retained credentials")
				}
				return res.Pending, err
			}
			if _, err := ws.LoginPassword(ctx, "alice", "incorrect", ip); err == nil || errors.Is(err, authflow.ErrFactorUnavailable) || strings.Contains(err.Error(), "passkey") {
				t.Fatal("unexpected password refusal")
			}
			pending, err := login()
			blocked := absent || tc.ip
			if blocked {
				if !errors.Is(err, authflow.ErrFactorUnavailable) || pending != "" {
					t.Fatalf("key-only login: %v", err)
				}
				if strings.Contains(err.Error(), "edition") != absent || strings.Contains(err.Error(), "IP address") != tc.ip {
					t.Fatalf("wrong cause: %v", err)
				}
			} else if err != nil || pending == "" {
				t.Fatalf("missing key challenge: %v", err)
			}
			seed := enrollTOTP(t, s, u.ID)
			_, hashes, err := recovery.New(1)
			if err != nil {
				t.Fatal(err)
			}
			if err = s.Store.ReplaceRecoveryCodes(ctx, u.ID, hashes); err != nil {
				t.Fatal(err)
			}
			epoch, _, err := s.Store.UserEpoch(ctx, u.ID)
			if err != nil {
				t.Fatal(err)
			}
			if blocked {
				cancelled, cancel := context.WithCancel(ctx)
				cancel()
				err = ws.DisableTOTP(cancelled, u.ID, ip)
				if err == nil || strings.Contains(err.Error(), "IP address") || strings.Contains(err.Error(), "edition") {
					t.Fatal("inventory error misclassified", err)
				}
			}
			err = ws.DisableTOTP(ctx, u.ID, ip)
			if !blocked {
				if err != nil {
					t.Fatal(err)
				}
				res, err := ws.LoginPassword(ctx, "alice", "hunter2hunter2", ip)
				if err != nil || !res.Passkeys || res.TOTP || res.Recovery || res.Cookie != nil {
					t.Fatalf("remaining keys unusable: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("removed the last usable factor and codes")
			}
			if n, err := s.Store.CountRecoveryCodes(ctx, u.ID); err != nil || n != 1 {
				t.Fatal("lost recovery code")
			}
			if after, _, err := s.Store.UserEpoch(ctx, u.ID); err != nil || after != epoch {
				t.Fatal("revoked session on refusal")
			}
			pending, err = login()
			if err != nil {
				t.Fatal(err)
			}
			done, err := ws.VerifyTOTP(ctx, pending, totp.Code(seed, totp.Step(now)), ip)
			if err != nil || done.Cookie == nil {
				t.Fatalf("TOTP did not survive: %v", err)
			}
		})
	}
}

// A retained enrollment is a policy fact even when its module is absent.
// Neither RequireNone nor forced enrollment may turn it into password-only.
func TestAbsentCredentialModulePreservesSecondFactorRequirement(t *testing.T) {
	for _, policy := range []string{"off", "admins", "all"} {
		for _, hardware := range []bool{false, true} {
			name := policy + "/passkey"
			if hardware {
				name = policy + "/hardware"
			}
			t.Run(name, func(t *testing.T) {
				s, ws, _ := twoFactorServer(t, policy)
				s.PasskeyFactory = nil
				ctx := context.Background()
				seedUser(t, s, "alice", "hunter2hunter2", "admin")
				u, err := s.Store.UserByName(ctx, "alice")
				if err != nil {
					t.Fatal(err)
				}
				_, err = s.Store.AddPasskey(ctx, sqlite.Passkey{
					UserID: u.ID, CredentialID: []byte("existing"), PublicKey: []byte("retained"),
					SecondFactorOnly: hardware,
				})
				if err != nil {
					t.Fatal(err)
				}
				result, err := ws.LoginPassword(ctx, "alice", "hunter2hunter2", "192.0.2.1")
				if !errors.Is(err, authflow.ErrFactorUnavailable) || result.Cookie != nil || result.MustEnroll || result.Pending != "" {
					t.Fatalf("missing module weakened login: result=%+v err=%v", result, err)
				}
				keys, err := s.Store.ListPasskeys(ctx, u.ID)
				if err != nil || len(keys) != 1 || keys[0].SecondFactorOnly != hardware || string(keys[0].PublicKey) != "retained" {
					t.Fatalf("retained enrollment changed: %+v %v", keys, err)
				}
				_, confirmed, _, err := s.Store.UserTOTP(ctx, u.ID)
				if err != nil || confirmed {
					t.Fatal("unexpected replacement factor", err)
				}
			})
		}
	}
}

func TestAbsentCredentialModuleStillAllowsExistingTOTPAndRecovery(t *testing.T) {
	for _, method := range []string{"totp", "recovery"} {
		t.Run(method, func(t *testing.T) {
			s, ws, now := twoFactorServer(t, "all")
			s.PasskeyFactory = nil
			ctx := context.Background()
			seedUser(t, s, "alice", "hunter2hunter2", "admin")
			u, err := s.Store.UserByName(ctx, "alice")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.Store.AddPasskey(ctx, sqlite.Passkey{UserID: u.ID, CredentialID: []byte("retained"), PublicKey: []byte("key")}); err != nil {
				t.Fatal(err)
			}
			var code string
			if method == "totp" {
				seed := enrollTOTP(t, s, u.ID)
				code = totp.Code(seed, totp.Step(now))
			} else {
				codes, hashes, err := recovery.New(1)
				if err != nil {
					t.Fatal(err)
				}
				if err := s.Store.ReplaceRecoveryCodes(ctx, u.ID, hashes); err != nil {
					t.Fatal(err)
				}
				code = codes[0]
			}
			pending, err := ws.LoginPassword(ctx, "alice", "hunter2hunter2", "192.0.2.1")
			if err != nil || pending.Pending == "" || pending.Cookie != nil || pending.Passkeys || pending.MustEnroll {
				t.Fatalf("usable factor lost: %+v %v", pending, err)
			}
			if method == "totp" {
				done, err := ws.VerifyTOTP(ctx, pending.Pending, code, "192.0.2.1")
				if err != nil || done.Cookie == nil {
					t.Fatalf("TOTP failed: %+v %v", done, err)
				}
				if _, err := ws.VerifyTOTP(ctx, pending.Pending, code, "192.0.2.1"); err == nil {
					t.Fatal("pending handle replayed")
				}
			} else {
				other, err := ws.LoginPassword(ctx, "alice", "hunter2hunter2", "192.0.2.1")
				if err != nil || other.Pending == "" {
					t.Fatal("second pending login", err)
				}
				done, err := ws.VerifyRecovery(ctx, pending.Pending, code, "192.0.2.1")
				if err != nil || done.Cookie == nil {
					t.Fatalf("recovery failed: %+v %v", done, err)
				}
				retry, err := ws.VerifyRecovery(ctx, other.Pending, code, "192.0.2.1")
				if !errors.Is(err, authflow.ErrFactorUnavailable) || retry.Pending != "" || retry.Cookie != nil {
					t.Fatal("stale recovery challenge", err)
				}
				again, err := ws.LoginPassword(ctx, "alice", "hunter2hunter2", "192.0.2.1")
				if !errors.Is(err, authflow.ErrFactorUnavailable) || again.Cookie != nil {
					t.Fatal("spent recovery weakened next login", err)
				}
			}
		})
	}
}

func TestAbsentCredentialModuleRefusesDirectCeremonies(t *testing.T) {
	s, ws, _ := twoFactorServer(t, "off")
	s.PasskeyFactory = nil
	ctx := context.Background()
	request := httptest.NewRequest("POST", "/", strings.NewReader("{}"))
	check := func(err error) {
		t.Helper()
		var denied *capability.Unavailable
		if !errors.As(err, &denied) || denied.RequiredEdition != "home" {
			t.Fatalf("missing capability refusal: %v", err)
		}
	}
	_, _, err := ws.BeginPasskeyRegistration(ctx, 1)
	check(err)
	check(ws.FinishPasskeyRegistration(ctx, 1, "token", "name", request))
	_, _, err = ws.BeginSecurityKeyRegistration(ctx, 1)
	check(err)
	check(ws.FinishSecurityKeyRegistration(ctx, 1, "token", "name", request))
	_, _, err = ws.BeginPasskeyLogin(ctx, "192.0.2.1")
	check(err)
	_, err = ws.FinishPasskeyLogin(ctx, "token", "192.0.2.1", request)
	check(err)
	_, _, err = ws.BeginSecurityKeyStepUp(ctx, "pending", "192.0.2.1")
	check(err)
	_, err = ws.FinishSecurityKeyStepUp(ctx, "pending", "token", "192.0.2.1", request)
	check(err)
}
