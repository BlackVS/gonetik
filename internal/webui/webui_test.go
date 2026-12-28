package webui

import (
	"context"
	"errors"
	"fmt"
	"github.com/BlackVS/gonetik/internal/edition"
	"github.com/go-chi/chi/v5"
	"html"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/jobs"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/snapshot"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	passwd "github.com/BlackVS/gonetik/deps/gosec2fa/password"
	"github.com/BlackVS/gonetik/deps/gosec2fa/recovery"
	"github.com/BlackVS/gonetik/deps/gosec2fa/totp"
)

// noSessions resolves nothing: every request looks logged-out, which is what
// an expired session looks like to requireSession.
type noSessions struct{ fakeSessions }

func (noSessions) Resolve(*http.Request) (Session, bool) { return Session{}, false }

// fakeSessions grants an admin session to every request, so page rendering
// can be exercised without the API layer.
type fakeSessions struct{}

func (fakeSessions) Resolve(*http.Request) (Session, bool) {
	return Session{Actor: "web:test", Scopes: []string{"admin"}, CSRF: "csrf-test"}, true
}
func (fakeSessions) Login(context.Context, string, string) (*http.Cookie, error) { return nil, nil }
func (fakeSessions) LoginPassword(context.Context, string, string, string) (LoginResult, error) {
	return LoginResult{}, nil
}
func (fakeSessions) VerifyTOTP(context.Context, string, string, string) (LoginResult, error) {
	return LoginResult{}, nil
}
func (fakeSessions) VerifyRecovery(context.Context, string, string, string) (LoginResult, error) {
	return LoginResult{}, nil
}
func (fakeSessions) ConfirmEnroll(context.Context, string, string, string) (LoginResult, []string, error) {
	return LoginResult{}, nil, nil
}
func (fakeSessions) StartTOTPEnroll(context.Context, int64, string) (string, string, error) {
	return "", "", nil
}
func (fakeSessions) ConfirmTOTPEnroll(context.Context, int64, string, string) ([]string, error) {
	return nil, nil
}
func (fakeSessions) DisableTOTP(context.Context, int64, string) error { return nil }
func (fakeSessions) RegenerateRecovery(context.Context, int64, string) ([]string, error) {
	return nil, nil
}
func (fakeSessions) TOTPEnrolled(context.Context, int64) (bool, error) { return false, nil }
func (fakeSessions) HasUsers(context.Context) bool                     { return false }
func (fakeSessions) Logout(http.ResponseWriter, *http.Request)         {}
func (fakeSessions) ListSessions(int64, string) []SessionInfo          { return nil }
func (fakeSessions) RevokeSession(string, int64) bool                  { return true }
func (fakeSessions) RevokeOtherSessions(int64, string)                 {}

func (fakeSessions) BeginPasskeyLogin(context.Context, string) ([]byte, string, error) {
	return []byte(`{"publicKey":{"challenge":"AAAA"}}`), "ceremony-1", nil
}
func (fakeSessions) FinishPasskeyLogin(context.Context, string, string, *http.Request) (*http.Cookie, error) {
	return &http.Cookie{Name: "s", Value: "1"}, nil
}
func (fakeSessions) BeginSecurityKeyStepUp(context.Context, string, string) ([]byte, string, error) {
	return []byte(`{"publicKey":{"challenge":"AAAA"}}`), "ceremony-2", nil
}
func (fakeSessions) FinishSecurityKeyStepUp(context.Context, string, string, string, *http.Request) (LoginResult, error) {
	return LoginResult{Cookie: &http.Cookie{Name: "s", Value: "1"}}, nil
}
func (fakeSessions) BeginPasskeyRegistration(context.Context, int64) ([]byte, string, error) {
	return []byte(`{"publicKey":{"challenge":"AAAA"}}`), "ceremony-3", nil
}
func (fakeSessions) FinishPasskeyRegistration(context.Context, int64, string, string, *http.Request) error {
	return nil
}
func (fakeSessions) BeginSecurityKeyRegistration(context.Context, int64) ([]byte, string, error) {
	return []byte(`{"publicKey":{"challenge":"AAAA"}}`), "ceremony-4", nil
}
func (fakeSessions) FinishSecurityKeyRegistration(context.Context, int64, string, string, *http.Request) error {
	return nil
}

// readSessions grants a read-scope (non-admin) session to every request, for
// asserting the UI's privilege boundary matches the API's.
type readSessions struct{ fakeSessions }

func (readSessions) Resolve(*http.Request) (Session, bool) {
	return Session{Actor: "web:reader", Scopes: []string{"read"}, CSRF: "csrf-test"}, true
}

// fakeUserSessions is a signed-in user account (not a token), for the
// account page.
// accountSessions backs the account page's 2FA actions with the real store
// and secret box, mirroring what the api layer's flow does — the account
// tests assert persisted state (confirmed factor, recovery-code count), and
// the production path (webSessions -> authflow.Flow) is covered by
// internal/api's own tests.
type accountSessions struct {
	fakeUserSessions
	st  *sqlite.Store
	box *secret.Box
	now func() time.Time
	// readTOTP is the enrollment guard's storage read; tests make it fail to
	// assert the handler fails CLOSED (the module's flow does the same).
	readTOTP func(context.Context, int64) ([]byte, bool, int64, error)
}

func (a accountSessions) totp(ctx context.Context, id int64) ([]byte, bool, int64, error) {
	if a.readTOTP != nil {
		return a.readTOTP(ctx, id)
	}
	return a.st.UserTOTP(ctx, id)
}

func (a accountSessions) StartTOTPEnroll(ctx context.Context, userID int64, _ string) (string, string, error) {
	_, confirmed, _, err := a.totp(ctx, userID)
	if err != nil {
		return "", "", err
	}
	if confirmed {
		return "", "", ErrAlreadyEnrolled
	}
	seed, err := totp.NewSeed()
	if err != nil {
		return "", "", err
	}
	sealed, err := a.box.Seal(seed, secret.UserTOTPAAD(userID))
	if err != nil {
		return "", "", err
	}
	if err := a.st.SetUserTOTP(ctx, userID, sealed); err != nil {
		return "", "", err
	}
	u, err := a.st.UserByID(ctx, userID)
	if err != nil {
		return "", "", err
	}
	return totp.SecretKey(seed), totp.URL("gonetik", u.Username, seed), nil
}

func (a accountSessions) ConfirmTOTPEnroll(ctx context.Context, userID int64, code string, _ string) ([]string, error) {
	sealed, confirmed, _, err := a.st.UserTOTP(ctx, userID)
	if err != nil || len(sealed) == 0 || confirmed {
		return nil, errors.New("start the enrollment again")
	}
	seed, err := a.box.Open(sealed, secret.UserTOTPAAD(userID))
	if err != nil {
		return nil, err
	}
	step, ok := totp.Verify(seed, code, a.now(), 0)
	if !ok {
		return nil, errors.New("that code is not right — check your authenticator and try again")
	}
	if err := a.st.ConfirmUserTOTP(ctx, userID); err != nil {
		return nil, err
	}
	_ = a.st.SetTOTPLastStep(ctx, userID, step)
	return a.RegenerateRecovery(ctx, userID, "")
}

func (a accountSessions) DisableTOTP(ctx context.Context, userID int64, _ string) error {
	return a.st.ClearUserTOTP(ctx, userID)
}

func (a accountSessions) RegenerateRecovery(ctx context.Context, userID int64, _ string) ([]string, error) {
	codes, hashes, err := recovery.New(10)
	if err != nil {
		return nil, err
	}
	return codes, a.st.ReplaceRecoveryCodes(ctx, userID, hashes)
}

func (a accountSessions) TOTPEnrolled(ctx context.Context, userID int64) (bool, error) {
	_, confirmed, _, err := a.totp(ctx, userID)
	return confirmed, err
}

type fakeUserSessions struct{ fakeSessions }

func (fakeUserSessions) Resolve(*http.Request) (Session, bool) {
	return Session{
		Actor: "user:alice", User: "alice", UserID: 1, ID: "sess-current",
		Scopes: []string{"admin"}, CSRF: "csrf-test",
	}, true
}
func (fakeUserSessions) ListSessions(_ int64, current string) []SessionInfo {
	return []SessionInfo{
		{ID: "sess-current", IP: "10.0.0.9", Created: time.Now().Add(-time.Hour), LastSeen: time.Now(), Current: true},
		{ID: "sess-other", IP: "10.0.0.8", Created: time.Now().Add(-2 * time.Hour), LastSeen: time.Now().Add(-time.Minute)},
	}
}

func testUI(t *testing.T) (http.Handler, *sqlite.Store) {
	t.Helper()
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "gonetik.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	engine := jobs.New(st, nil, nil, slog.New(slog.DiscardHandler), 1)
	edition.Current().Configure(engine)
	h := Handler(Config{
		Store: st, Engine: engine,
		Sessions: fakeSessions{}, Logger: slog.New(slog.DiscardHandler), Version: "test",
		RunDetached: func(_ string, fn func(context.Context)) { /* sync noop */ },
	})
	// Mount at /ui exactly like the API server does, so relative routes and
	// the /ui/... links in templates line up.
	root := chi.NewRouter()
	root.Mount("/ui", h)
	return root, st
}

// TestAuditPageRequiresAdmin is a regression test for a cross-surface drift:
// GET /api/v1/audit is admin-scoped because the audit log reveals
// administrative activity, but /ui/audit served the same data to any
// authenticated session — including one minted from a read-scope token. The
// page must refuse non-admin sessions, the nav must not advertise it to
// them, and admins keep both.
func TestAuditPageRequiresAdmin(t *testing.T) {
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "gonetik.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	newRoot := func(s Sessions) http.Handler {
		root := chi.NewRouter()
		root.Mount("/ui", Handler(Config{
			Store: st, Engine: jobs.New(st, nil, nil, slog.New(slog.DiscardHandler), 1),
			Sessions: s, Logger: slog.New(slog.DiscardHandler), Version: "test",
			RunDetached: func(_ string, fn func(context.Context)) {},
		}))
		return root
	}

	reader := httptest.NewServer(newRoot(readSessions{}))
	defer reader.Close()
	resp, err := http.Get(reader.URL + "/ui/audit")
	if err != nil {
		t.Fatal(err)
	}
	if body := readBody(resp); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("read-scope /ui/audit: status %d, want 403\n%s", resp.StatusCode, body)
	}
	resp, err = http.Get(reader.URL + "/ui/devices")
	if err != nil {
		t.Fatal(err)
	}
	if body := readBody(resp); strings.Contains(body, `href="/ui/audit"`) || strings.Contains(body, `id="nav-audit"`) || strings.Contains(body, `id="nav-settings"`) {
		t.Fatalf("nav still advertises the audit page to a read-scope session:\n%s", body)
	}

	admin := httptest.NewServer(newRoot(fakeSessions{}))
	defer admin.Close()
	resp, err = http.Get(admin.URL + "/ui/audit")
	if err != nil {
		t.Fatal(err)
	}
	if body := readBody(resp); resp.StatusCode != http.StatusOK {
		t.Fatalf("admin /ui/audit: status %d, want 200\n%s", resp.StatusCode, body)
	}
}

// TestSensitiveSnapshotRequiresAdminInUI mirrors the API rule on the web
// surface: a show-sensitive snapshot's body — and any diff derived from it —
// is admin-only, so a browser session minted from a read-scope token cannot
// collect here what the API and MCP withhold from it.
func TestSensitiveSnapshotRequiresAdminInUI(t *testing.T) {
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "gonetik.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()
	devID, err := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "10.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	const leak = "cleartext-wg-key"
	plainC := "/ip pool\nadd name=a ranges=1.1.1.1\n"
	secretC := "/interface wireguard\nadd name=wg0 private-key=\"" + leak + "\"\n"
	plainID, err := st.InsertSnapshot(ctx, domain.ConfigSnapshot{
		DeviceID: devID, TakenAt: time.Now().Add(-time.Hour), SHA256: "a",
	}, snapshot.Compress(plainC), snapshot.Compress(plainC))
	if err != nil {
		t.Fatal(err)
	}
	secretID, err := st.InsertSnapshot(ctx, domain.ConfigSnapshot{
		DeviceID: devID, TakenAt: time.Now(), SHA256: "b", Sensitive: true,
	}, snapshot.Compress(secretC), snapshot.Compress(secretC))
	if err != nil {
		t.Fatal(err)
	}
	newRoot := func(s Sessions) http.Handler {
		root := chi.NewRouter()
		root.Mount("/ui", Handler(Config{
			Store: st, Engine: jobs.New(st, nil, nil, slog.New(slog.DiscardHandler), 1),
			Sessions: s, Logger: slog.New(slog.DiscardHandler), Version: "test",
			RunDetached: func(_ string, fn func(context.Context)) {},
		}))
		return root
	}

	reader := httptest.NewServer(newRoot(readSessions{}))
	defer reader.Close()
	resp, err := http.Get(fmt.Sprintf("%s/ui/snapshots/%d", reader.URL, secretID))
	if err != nil {
		t.Fatal(err)
	}
	if body := readBody(resp); resp.StatusCode != http.StatusForbidden || strings.Contains(body, leak) {
		t.Fatalf("read-scope snapshot page: status %d (want 403), leaked=%v", resp.StatusCode, strings.Contains(body, leak))
	}
	resp, err = http.Get(fmt.Sprintf("%s/ui/diff?old=%d&new=%d", reader.URL, plainID, secretID))
	if err != nil {
		t.Fatal(err)
	}
	if body := readBody(resp); strings.Contains(body, leak) {
		t.Fatal("read-scope diff page reproduced the sensitive snapshot's secrets")
	}

	admin := httptest.NewServer(newRoot(fakeSessions{}))
	defer admin.Close()
	resp, err = http.Get(fmt.Sprintf("%s/ui/snapshots/%d", admin.URL, secretID))
	if err != nil {
		t.Fatal(err)
	}
	if body := readBody(resp); resp.StatusCode != http.StatusOK || !strings.Contains(body, leak) {
		t.Fatalf("admin snapshot page: status %d, secret shown=%v (want 200, true)", resp.StatusCode, strings.Contains(body, leak))
	}
}

// TestTemplatesParse ensures every page template parses and its main content
// block renders without a missing-field or bad-pipeline error — the cheapest
// guard against a template typo shipping.
func TestAllPagesRender(t *testing.T) {
	h, st := testUI(t)
	ctx := context.Background()
	// Seed enough data that list/detail pages have rows to render.
	devID, _ := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "10.0.0.1"})
	planID, _ := st.CreateChangePlan(ctx, domain.ChangePlan{Title: "p", Script: "/x"}, []int64{devID})
	campID, _ := st.CreateCampaign(ctx, domain.UpdateCampaign{Name: "c", TargetVersion: "7.1"})
	seedEditionPages(t, st)

	srv := httptest.NewServer(h)
	defer srv.Close()

	paths := []string{
		"/ui/", "/ui/devices", "/ui/devices/1", "/ui/diff", "/ui/changes",
		"/ui/changes/1", "/ui/campaigns", "/ui/campaigns/1", "/ui/jobs",
		"/ui/audit", "/ui/admin", "/ui/admin/retention", "/ui/recovery",
		"/ui/security", "/ui/security/devices/1", "/ui/security/config-checks", "/ui/security/config-checks/1",
		"/ui/firewall", "/ui/firewall/zones/lan", "/ui/firewall/groups/admin",
		"/ui/firewall/revisions/1", "/ui/firewall/cell?from=lan&to=dmz",
		"/ui/firewall/simulate?src_zone=lan&dst_zone=wan",
	}
	_ = planID
	_ = campID
	for _, p := range paths {
		resp, err := http.Get(srv.URL + p)
		if err != nil {
			t.Fatalf("GET %s: %v", p, err)
		}
		body := readBody(resp)
		want := http.StatusOK
		if !hasCapability("configuration.changes") && (strings.HasPrefix(p, "/ui/changes") || strings.HasPrefix(p, "/ui/firewall")) {
			want = http.StatusForbidden
		}
		if resp.StatusCode != want {
			t.Fatalf("GET %s: status %d\n%s", p, resp.StatusCode, body)
		}
		if want == http.StatusOK && !strings.Contains(body, "<") {
			t.Fatalf("GET %s: empty render", p)
		}
	}
}

// TestFragmentRequestsRenderContentOnly: an HX-Request must return the inner
// content, not the full HTML document (no <html> wrapper).
func TestFragmentRequestOmitsLayout(t *testing.T) {
	h, _ := testUI(t)
	srv := httptest.NewServer(h)
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/ui/devices", nil)
	req.Header.Set("HX-Request", "true")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body := readBody(resp)
	if strings.Contains(body, "<html") {
		t.Fatal("fragment request returned the full layout")
	}
	if !strings.Contains(body, "Devices") {
		t.Fatalf("fragment missing page content: %s", body)
	}
}

// TestFlashTokenRedeemedOnce: a flash message minted by the server survives
// the redirect and renders as a banner, exactly once.
func TestFlashTokenRedeemedOnce(t *testing.T) {
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "gonetik.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	// newUI, not Handler: the flash token is minted server-side, so the test
	// needs the same ui the routes were built from.
	u := newUI(Config{
		Store: st, Sessions: fakeSessions{}, Logger: slog.New(slog.DiscardHandler), Version: "test",
	})
	root := chi.NewRouter()
	root.Mount("/ui", u.routes())
	srv := httptest.NewServer(root)
	defer srv.Close()

	tok := u.flashes.Mint("Backup enqueued — watch the runs list.")

	get := func() string {
		resp, err := http.Get(srv.URL + "/ui/devices?flash=" + url.QueryEscape(tok))
		if err != nil {
			t.Fatal(err)
		}
		return readBody(resp)
	}
	body := get()
	if !strings.Contains(body, "banner-ok") || !strings.Contains(body, "Backup enqueued") {
		t.Fatalf("flash banner not rendered:\n%s", body)
	}
	// One-shot: replaying the same URL must not resurrect the banner (and a
	// stale bookmark must not keep announcing an action that long since ran).
	if body := get(); strings.Contains(body, "banner-ok") {
		t.Fatal("the flash token was redeemable twice")
	}
}

// TestFlashParamIsNotAReflector is a regression test: the ?flash= param used
// to carry the message text itself, so any link could put arbitrary words
// inside the trusted green success banner on a genuine gonetik page. Escaped,
// so never XSS — but the same phishing primitive the login page's reason
// whitelist exists to prevent. The param now carries an opaque token; text
// that is not one renders no banner at all.
func TestFlashParamIsNotAReflector(t *testing.T) {
	h, _ := testUI(t)
	srv := httptest.NewServer(h)
	defer srv.Close()

	const phish = "Your session expired, re-enter your password below"
	resp, err := http.Get(srv.URL + "/ui/devices?flash=" + url.QueryEscape(phish))
	if err != nil {
		t.Fatal(err)
	}
	body := readBody(resp)
	if strings.Contains(body, phish) {
		t.Fatal("attacker-supplied text was reflected into the page")
	}
	if strings.Contains(body, "banner-ok") {
		t.Fatal("a bogus flash token still rendered a trusted success banner")
	}
}

// TestConvertedActionsRedirectWithFlash: htmx-converted actions answer an
// HX-Request with an HX-Redirect that carries the one-shot flash message.
func TestConvertedActionsRedirectWithFlash(t *testing.T) {
	h, st := testUI(t)
	id, err := st.CreateJobDef(context.Background(), domain.JobDefinition{
		Name: "nightly", Kind: domain.JobConfigBackup, CronExpr: "0 3 * * *",
		Params: map[string]string{}, Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodPost,
		fmt.Sprintf("%s/ui/jobs/%d/toggle", srv.URL, id), strings.NewReader("enabled=false"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("HX-Request", "true")
	req.Header.Set("X-CSRF-Token", "csrf-test")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	readBody(resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	loc := resp.Header.Get("HX-Redirect")
	if !strings.Contains(loc, "/ui/jobs?flash=") {
		t.Fatalf("HX-Redirect %q does not carry a flash message", loc)
	}
}

// TestConfirmRendersDialog: a destructive action without an intent renders
// the native-dialog confirm fragment; replaying with the minted intent
// executes and redirects.
func TestConfirmRendersDialog(t *testing.T) {
	h, st := testUI(t)
	id, err := st.CreateJobDef(context.Background(), domain.JobDefinition{
		Name: "doomed", Kind: domain.JobFacts, CronExpr: "0 5 * * *",
		Params: map[string]string{}, Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	post := func(body string) *http.Response {
		req, _ := http.NewRequest(http.MethodPost,
			fmt.Sprintf("%s/ui/jobs/%d/delete", srv.URL, id), strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("HX-Request", "true")
		req.Header.Set("X-CSRF-Token", "csrf-test")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	resp := post("")
	body := readBody(resp)
	if !strings.Contains(body, "<dialog") || !strings.Contains(body, "data-autoshow") {
		t.Fatalf("confirm did not render a data-autoshow dialog:\n%s", body)
	}
	_, rest, found := strings.Cut(body, `name="intent" value="`)
	if !found {
		t.Fatalf("no intent field in confirm dialog:\n%s", body)
	}
	intent, _, _ := strings.Cut(rest, `"`)

	resp = post("intent=" + url.QueryEscape(intent))
	readBody(resp)
	if got := resp.Header.Get("HX-Redirect"); !strings.Contains(got, "/ui/jobs?flash=") {
		t.Fatalf("confirmed delete did not redirect with flash, got %q", got)
	}
}

// TestDeviceAuditFragment: the device page's Audit tab surfaces the same
// offline config-audit findings the CLI/REST/MCP produce — both a visible-rule
// finding and a version-inferred factory-default one — and shows a friendly
// empty state, not an error, for a device that has never been backed up.
func TestDeviceAuditFragment(t *testing.T) {
	h, st := testUI(t)
	ctx := context.Background()

	devID, err := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "10.0.0.1", OSVersion: "7.23.1"})
	if err != nil {
		t.Fatal(err)
	}
	if err = st.UpdateDeviceFacts(ctx, devID, domain.Device{OSVersion: "7.23.1"}); err != nil {
		t.Fatal(err)
	}
	// telnet visibly enabled (fires regardless of version), on a 7.23 snapshot
	// so the reverse-proxy factory default is inferred from the version too.
	body := "/ip firewall filter\nadd action=drop chain=input\n/ip service\nset telnet disabled=no\n/ip ssh\nset strong-crypto=yes\n"
	if _, err := st.InsertSnapshot(ctx, domain.ConfigSnapshot{
		DeviceID: devID, SHA256: "a", OSVersion: "7.23.1", Reason: domain.ReasonManual,
	}, snapshot.Compress(body), snapshot.Compress(body)); err != nil {
		t.Fatal(err)
	}

	engine := jobs.New(st, nil, nil, slog.New(slog.DiscardHandler), 1)
	edition.Current().Configure(engine)
	if _, err := engine.RecordConfigCheck(ctx, devID); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	resp, err := http.Get(fmt.Sprintf("%s/ui/devices/%d/audit-fragment", srv.URL, devID))
	if err != nil {
		t.Fatal(err)
	}
	b := readBody(resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("audit fragment: status %d\n%s", resp.StatusCode, b)
	}
	if !strings.Contains(b, "insecure service") {
		t.Fatalf("the visible telnet finding is missing from the audit pane:\n%s", b)
	}
	if !strings.Contains(b, "reverse-proxy") {
		t.Fatalf("the version-inferred factory-default finding is missing:\n%s", b)
	}
	if !strings.Contains(b, "pill-bad") {
		t.Fatalf("no severity pill rendered:\n%s", b)
	}

	// A device with no snapshot: guidance, not an error.
	devID2, err := st.CreateDevice(ctx, domain.Device{Name: "r2", Address: "10.0.0.2"})
	if err != nil {
		t.Fatal(err)
	}
	resp2, err := http.Get(fmt.Sprintf("%s/ui/devices/%d/audit-fragment", srv.URL, devID2))
	if err != nil {
		t.Fatal(err)
	}
	if b2 := readBody(resp2); !strings.Contains(b2, "No saved assessment is available") {
		t.Fatalf("empty-state guidance missing for a device with no snapshot:\n%s", b2)
	}
}

// TestDiffColorized: the diff page classifies lines into d-* spans, escapes
// router config, and offers device/snapshot pickers.
func TestDiffColorized(t *testing.T) {
	h, st := testUI(t)
	ctx := context.Background()
	devID, err := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "10.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	oldC := "/ip firewall filter\nadd action=accept chain=input protocol=icmp\n"
	newC := "/ip firewall filter\nadd action=drop chain=input comment=\"<b>\"\n"
	oldID, err := st.InsertSnapshot(ctx, domain.ConfigSnapshot{
		DeviceID: devID, TakenAt: time.Now().Add(-time.Hour), SHA256: "a",
	}, snapshot.Compress(oldC), snapshot.Compress(oldC))
	if err != nil {
		t.Fatal(err)
	}
	newID, err := st.InsertSnapshot(ctx, domain.ConfigSnapshot{
		DeviceID: devID, TakenAt: time.Now(), SHA256: "b",
	}, snapshot.Compress(newC), snapshot.Compress(newC))
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(h)
	defer srv.Close()
	resp, err := http.Get(fmt.Sprintf("%s/ui/diff?old=%d&new=%d", srv.URL, oldID, newID))
	if err != nil {
		t.Fatal(err)
	}
	body := readBody(resp)
	for _, want := range []string{`class="d-add"`, `class="d-del"`, `class="d-path"`, "&lt;", "&gt;", "diff-device"} {
		if !strings.Contains(body, want) {
			t.Fatalf("diff page missing %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "<b>") {
		t.Fatal("router config rendered unescaped")
	}
	// Highlight spans may split escaped text; compare decoded text nodes
	// rather than requiring one contiguous HTML entity sequence.
	withoutSpans := regexp.MustCompile(`<\/?span(?: class="[^"]*")?>`).ReplaceAllString(body, "")
	if !strings.Contains(html.UnescapeString(withoutSpans), `add action=drop chain=input comment="<b>"`) {
		t.Fatal("highlighting changed the visible router configuration")
	}
	if !strings.Contains(body, fmt.Sprintf(`href="/ui/devices/%d">Back to device</a>`, devID)) {
		t.Fatal("same-device comparison missing device return link")
	}
	for _, path := range []string{"/ui/diff", fmt.Sprintf("/ui/diff?old=%d", oldID), fmt.Sprintf("/ui/diff?old=%d&new=999999", oldID)} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		if body := readBody(resp); !strings.Contains(body, `href="/ui/devices">Back to devices</a>`) || strings.Contains(body, `>Back to device</a>`) {
			t.Fatalf("%s has a misleading device return link", path)
		}
	}
}

// TestAccessibilityLandmarks: the layout carries a skip link and the device
// page renders an ARIA tablist.
func TestAccessibilityLandmarks(t *testing.T) {
	h, st := testUI(t)
	if _, err := st.CreateDevice(context.Background(), domain.Device{Name: "r1", Address: "10.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/ui/")
	if err != nil {
		t.Fatal(err)
	}
	if body := readBody(resp); !strings.Contains(body, `class="skip"`) {
		t.Fatal("layout missing skip link")
	}
	resp, err = http.Get(srv.URL + "/ui/devices/1")
	if err != nil {
		t.Fatal(err)
	}
	body := readBody(resp)
	for _, want := range []string{`role="tablist"`, `role="tab"`, `role="tabpanel"`, `aria-selected="true"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("device page missing %s", want)
		}
	}
	if strings.Contains(body, "showTab(") {
		t.Fatal("inline tab script still present")
	}
}

// TestDevicesPagination: 120 devices split into pages; the SSE refresh URL
// carries the page state so a refetch stays on the page being viewed.
func TestDevicesPagination(t *testing.T) {
	h, st := testUI(t)
	ctx := context.Background()
	for i := range 120 {
		if _, err := st.CreateDevice(ctx, domain.Device{
			Name: fmt.Sprintf("r%03d", i), Address: "10.0.0.1",
		}); err != nil {
			t.Fatal(err)
		}
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/ui/devices?page=2")
	if err != nil {
		t.Fatal(err)
	}
	body := readBody(resp)
	for _, want := range []string{"page 2 of 2", "120 total", `hx-get="/ui/devices?page=2"`, "r119", "table-filter"} {
		if !strings.Contains(body, want) {
			t.Fatalf("devices page 2 missing %q", want)
		}
	}
	if strings.Contains(body, ">r001<") {
		t.Fatal("page 2 shows page 1 rows")
	}
}

// TestDevicesSortWhitelist: a hostile sort param falls back to name order
// and must not error.
func TestDevicesSortWhitelist(t *testing.T) {
	h, st := testUI(t)
	ctx := context.Background()
	for _, n := range []string{"bbb", "aaa"} {
		if _, err := st.CreateDevice(ctx, domain.Device{Name: n, Address: "10.0.0.1"}); err != nil {
			t.Fatal(err)
		}
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/ui/devices?sort=" + url.QueryEscape(";DROP TABLE devices--") + "&dir=desc")
	if err != nil {
		t.Fatal(err)
	}
	body := readBody(resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if strings.Index(body, ">aaa<") > strings.Index(body, ">bbb<") {
		t.Fatal("hostile sort did not fall back to name order")
	}
}

// TestRunsFragmentShared: the shared runs-table block serves both the
// dashboard (unpaged) and the jobs page (paged) variants.
func TestRunsFragmentShared(t *testing.T) {
	h, _ := testUI(t)
	srv := httptest.NewServer(h)
	defer srv.Close()

	for _, q := range []string{"", "?page=1"} {
		resp, err := http.Get(srv.URL + "/ui/runs-fragment" + q)
		if err != nil {
			t.Fatal(err)
		}
		body := readBody(resp)
		if !strings.Contains(body, "Recent runs") || !strings.Contains(body, "table-wrap widget") {
			t.Fatalf("runs fragment (%q) missing shared block markup:\n%s", q, body)
		}
	}
}

// fakeNoSession simulates an unauthenticated browser: Resolve fails, and
// Login accepts exactly one secret.
type fakeNoSession struct{ fakeSessions }

func (fakeNoSession) Resolve(*http.Request) (Session, bool) { return Session{}, false }
func (fakeNoSession) Login(_ context.Context, token, _ string) (*http.Cookie, error) {
	if token == "good" {
		return &http.Cookie{Name: "s", Value: "1"}, nil
	}
	return nil, fmt.Errorf("invalid token")
}

// fakeNoSessionUsers simulates an unauthenticated browser once accounts
// exist: password becomes the default step; alice/secret logs in.
type fakeNoSessionUsers struct{ fakeNoSession }

func (fakeNoSessionUsers) HasUsers(context.Context) bool { return true }
func (fakeNoSessionUsers) LoginPassword(_ context.Context, user, pass, _ string) (LoginResult, error) {
	if user == "alice" && pass == "secret" {
		return LoginResult{Cookie: &http.Cookie{Name: "s", Value: "1"}}, nil
	}
	return LoginResult{}, fmt.Errorf("invalid username or password")
}

// TestPasswordLoginFlow: with users present the password step is the
// default, the token step stays reachable, and both outcomes work.
func TestPasswordLoginFlow(t *testing.T) {
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "gonetik.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	root := chi.NewRouter()
	root.Mount("/ui", Handler(Config{
		Store: st, Sessions: fakeNoSessionUsers{}, Logger: slog.New(slog.DiscardHandler), Version: "test",
		RunDetached: func(_ string, fn func(context.Context)) {},
	}))
	srv := httptest.NewServer(root)
	defer srv.Close()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}

	resp, err := client.Get(srv.URL + "/ui/login")
	if err != nil {
		t.Fatal(err)
	}
	body := readBody(resp)
	if !strings.Contains(body, `name="username"`) || !strings.Contains(body, "Use an API token instead") {
		t.Fatalf("password step not default:\n%s", body)
	}

	resp, err = client.Get(srv.URL + "/ui/login?step=token")
	if err != nil {
		t.Fatal(err)
	}
	if body := readBody(resp); !strings.Contains(body, `name="token"`) {
		t.Fatal("?step=token did not render the token step")
	}

	resp, err = client.PostForm(srv.URL+"/ui/login/password", url.Values{"username": {"alice"}, "password": {"wrong"}})
	if err != nil {
		t.Fatal(err)
	}
	if body := readBody(resp); !strings.Contains(body, "banner-error") || !strings.Contains(body, `name="username"`) {
		t.Fatal("failed password login did not re-render the password step with an error")
	}

	resp, err = client.PostForm(srv.URL+"/ui/login/password", url.Values{"username": {"alice"}, "password": {"secret"}})
	if err != nil {
		t.Fatal(err)
	}
	readBody(resp)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/ui/" {
		t.Fatalf("password login: status %d location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if len(resp.Cookies()) == 0 {
		t.Fatal("password login did not set the session cookie")
	}
}

// TestLoginStepFlow: the step-based login renders the token step, re-renders
// it with an error on a bad secret (plain-POST fallback), and redirects on
// success for both the plain and htmx paths.
func TestLoginStepFlow(t *testing.T) {
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "gonetik.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	root := chi.NewRouter()
	root.Mount("/ui", Handler(Config{
		Store: st, Sessions: fakeNoSession{}, Logger: slog.New(slog.DiscardHandler), Version: "test",
		RunDetached: func(_ string, fn func(context.Context)) {},
	}))
	srv := httptest.NewServer(root)
	defer srv.Close()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}

	resp, err := client.Get(srv.URL + "/ui/login")
	if err != nil {
		t.Fatal(err)
	}
	if body := readBody(resp); !strings.Contains(body, "login-step") || !strings.Contains(body, `name="token"`) {
		t.Fatalf("login page missing token step:\n%s", body)
	}

	resp, err = client.PostForm(srv.URL+"/ui/login", url.Values{"token": {"bad"}})
	if err != nil {
		t.Fatal(err)
	}
	if body := readBody(resp); !strings.Contains(body, "banner-error") || !strings.Contains(body, `name="token"`) {
		t.Fatal("failed login did not re-render the token step with an error")
	}

	resp, err = client.PostForm(srv.URL+"/ui/login", url.Values{"token": {"good"}})
	if err != nil {
		t.Fatal(err)
	}
	readBody(resp)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/ui/" {
		t.Fatalf("plain login: got status %d location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if len(resp.Cookies()) == 0 {
		t.Fatal("plain login did not set the session cookie")
	}

	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/ui/login",
		strings.NewReader(url.Values{"token": {"good"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("HX-Request", "true")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	readBody(resp)
	if resp.Header.Get("HX-Redirect") != "/ui/" {
		t.Fatalf("htmx login: HX-Redirect = %q", resp.Header.Get("HX-Redirect"))
	}
}

// userUI is testUI with a signed-in user account and a frozen clock, for the
// account page.
func userUI(t *testing.T, now time.Time) (http.Handler, *sqlite.Store) {
	t.Helper()
	return userUIWithEngine(t, now, nil)
}

func userUIWithEngine(t *testing.T, now time.Time, configure func(*jobs.Engine)) (http.Handler, *sqlite.Store) {
	t.Helper()
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "gonetik.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	box, err := secret.LoadOrCreate(filepath.Join(t.TempDir(), "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	engine := jobs.New(st, nil, nil, slog.New(slog.DiscardHandler), 1)
	edition.Current().Configure(engine)
	engine.Box = box
	if configure != nil {
		configure(engine)
	}
	h := Handler(Config{
		Store: st, Engine: engine,
		Sessions: accountSessions{st: st, box: box, now: func() time.Time { return now }},
		Logger:   slog.New(slog.DiscardHandler), Version: "test",
		Now:         func() time.Time { return now },
		RunDetached: func(_ string, fn func(context.Context)) {},
	})
	root := chi.NewRouter()
	root.Mount("/ui", h)
	phc, err := passwd.Hash("hunter2hunter2")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateUser(context.Background(), "alice", phc, "admin"); err != nil {
		t.Fatal(err)
	}
	return root, st
}

// TestAccountPageAndTOTPEnrollment: the page renders for a user session, and
// enroll → confirm activates the factor and shows recovery codes once.
func TestAccountPageAndTOTPEnrollment(t *testing.T) {
	frozen := time.Unix(1_700_000_000, 0)
	h, st := userUI(t, frozen)
	srv := httptest.NewServer(h)
	defer srv.Close()
	ctx := context.Background()

	resp, err := http.Get(srv.URL + "/ui/account")
	if err != nil {
		t.Fatal(err)
	}
	body := readBody(resp)
	for _, want := range []string{"alice", "Two-factor authentication", "Active sessions", "10.0.0.8"} {
		if !strings.Contains(body, want) {
			t.Fatalf("account page missing %q", want)
		}
	}

	post := func(path, form string) string {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+path, strings.NewReader(form))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-CSRF-Token", "csrf-test")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode >= 400 {
			t.Fatalf("POST %s: status %d\n%s", path, resp.StatusCode, readBody(resp))
		}
		return readBody(resp)
	}

	body = post("/ui/account/totp/enroll", "")
	if !strings.Contains(body, "data:image/png;base64,") {
		t.Fatalf("enrollment did not render a QR code:\n%s", body)
	}
	u, _ := st.UserByName(ctx, "alice")
	sealed, confirmed, _, _ := st.UserTOTP(ctx, u.ID)
	if len(sealed) == 0 || confirmed {
		t.Fatal("enrollment should stage an unconfirmed seed")
	}

	// Confirm with a code derived from the staged seed.
	box, err := secret.LoadOrCreate(filepath.Join(t.TempDir(), "unused.key"))
	_ = box
	if err != nil {
		t.Fatal(err)
	}
	// Read the seed back the way the handler does, via the engine's box.
	seedKey := ""
	if i := strings.Index(body, `<code class="mono">`); i >= 0 {
		rest := body[i+len(`<code class="mono">`):]
		seedKey, _, _ = strings.Cut(rest, "<")
	}
	if seedKey == "" {
		t.Fatal("no manual-entry key rendered")
	}
	seed, err := totp.ParseSecretKey(seedKey)
	if err != nil {
		t.Fatal(err)
	}

	if got := post("/ui/account/totp/confirm", "code="+totp.Code(seed, totp.Step(frozen))); !strings.Contains(got, "Save your recovery codes") {
		t.Fatalf("confirmation did not show recovery codes:\n%s", got)
	}
	if _, confirmed, _, _ := st.UserTOTP(ctx, u.ID); !confirmed {
		t.Fatal("TOTP not confirmed after a valid code")
	}
	if n, _ := st.CountRecoveryCodes(ctx, u.ID); n != 10 {
		t.Fatalf("recovery codes stored = %d, want 10", n)
	}
}

// TestAccountTOTPDisableAndEnrollGuard: the disable dialog is the single
// confirmation — one POST carrying the password, checked on that POST, with no
// second generic modal implying it had already been accepted — and an
// already-enrolled user cannot silently unconfirm their factor by re-posting
// the enroll endpoint.
func TestAccountTOTPDisableAndEnrollGuard(t *testing.T) {
	frozen := time.Unix(1_700_000_000, 0)
	h, st := userUI(t, frozen)
	srv := httptest.NewServer(h)
	defer srv.Close()
	ctx := context.Background()
	u, _ := st.UserByName(ctx, "alice")

	post := func(path, form string) *http.Response {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+path, strings.NewReader(form))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-CSRF-Token", "csrf-test")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// Enroll and confirm, so there is a factor to disable.
	body := readBody(post("/ui/account/totp/enroll", ""))
	_, rest, ok := strings.Cut(body, `<code class="mono">`)
	if !ok {
		t.Fatal("no manual-entry key rendered")
	}
	key, _, _ := strings.Cut(rest, "<")
	seed, err := totp.ParseSecretKey(key)
	if err != nil {
		t.Fatal(err)
	}
	readBody(post("/ui/account/totp/confirm", "code="+totp.Code(seed, totp.Step(frozen))))
	if _, confirmed, _, _ := st.UserTOTP(ctx, u.ID); !confirmed {
		t.Fatal("setup: TOTP was not confirmed")
	}

	// Re-posting enroll must be refused, not silently unconfirm the factor.
	resp := post("/ui/account/totp/enroll", "")
	readBody(resp)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("re-enroll: status %d, want 409", resp.StatusCode)
	}
	if _, confirmed, _, _ := st.UserTOTP(ctx, u.ID); !confirmed {
		t.Fatal("re-posting enroll silently disabled the confirmed second factor")
	}

	// A wrong password is refused on the one POST that carries it — no second
	// modal, and the factor survives.
	resp = post("/ui/account/totp/disable", "password=wrongwrongwrong")
	body = readBody(resp)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong password: status %d, want 403\n%s", resp.StatusCode, body)
	}
	if strings.Contains(body, `name="intent"`) {
		t.Fatal("the disable dialog still stacks a second confirm modal on top of itself")
	}
	if _, confirmed, _, _ := st.UserTOTP(ctx, u.ID); !confirmed {
		t.Fatal("a wrong password disabled the second factor")
	}

	// The right password disables it, in one POST.
	resp = post("/ui/account/totp/disable", "password=hunter2hunter2")
	readBody(resp)
	if resp.StatusCode >= 400 {
		t.Fatalf("disable with the correct password: status %d", resp.StatusCode)
	}
	if _, confirmed, _, _ := st.UserTOTP(ctx, u.ID); confirmed {
		t.Fatal("TOTP is still enrolled after a confirmed disable")
	}
}

// TestActionRendersRetargetPageSlot: a non-GET htmx request that re-renders a
// whole page must land in the layout's #page slot — otherwise htmx injects the
// response into the posting form and the page nests inside its own panel. A
// GET must keep its declared target so fragment refreshes stay untouched.
func TestActionRendersRetargetPageSlot(t *testing.T) {
	h, _ := userUI(t, time.Now())
	srv := httptest.NewServer(h)
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/ui/account/totp/enroll", nil)
	req.Header.Set("HX-Request", "true")
	req.Header.Set("X-CSRF-Token", "csrf-test")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	readBody(resp)
	if got := resp.Header.Get("HX-Retarget"); got != "#page" {
		t.Fatalf("HX-Retarget = %q, want #page (the response nests inside the posting form otherwise)", got)
	}
	if got := resp.Header.Get("HX-Reswap"); got != "innerHTML show:window:top" {
		t.Fatalf("HX-Reswap = %q, want innerHTML show:window:top (one-shot content like recovery codes renders at the page top and must be scrolled into view)", got)
	}

	get, _ := http.NewRequest(http.MethodGet, srv.URL+"/ui/account", nil)
	get.Header.Set("HX-Request", "true")
	resp, err = http.DefaultClient.Do(get)
	if err != nil {
		t.Fatal(err)
	}
	readBody(resp)
	if got := resp.Header.Get("HX-Retarget"); got != "" {
		t.Fatalf("HX-Retarget = %q on a GET, want none (fragment refreshes keep their declared targets)", got)
	}
}

// TestLoginPageShowsOnlyWhitelistedReasons: the account page signs the user out
// for a password change, so the login page has to explain why — but it is
// unauthenticated, so it must render only fixed server-side strings keyed by a
// known reason. A free-text ?flash= would let anyone put arbitrary words inside
// a trusted success banner on the genuine sign-in page: escaped, so not XSS,
// but a clean phishing primitive.
func TestLoginPageShowsOnlyWhitelistedReasons(t *testing.T) {
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "gonetik.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	root := chi.NewRouter()
	root.Mount("/ui", Handler(Config{
		Store: st, Sessions: fakeNoSession{}, Logger: slog.New(slog.DiscardHandler), Version: "test",
		RunDetached: func(_ string, fn func(context.Context)) {},
	}))
	srv := httptest.NewServer(root)
	defer srv.Close()

	get := func(query string) string {
		resp, err := http.Get(srv.URL + "/ui/login" + query)
		if err != nil {
			t.Fatal(err)
		}
		return readBody(resp)
	}

	// A known reason renders its fixed message.
	body := get("?reason=password-changed")
	if !strings.Contains(body, "banner-ok") || !strings.Contains(body, "Password changed") {
		t.Fatalf("login page dropped a whitelisted reason:\n%s", body)
	}

	// Attacker-supplied text must not reach the banner, by either param.
	for _, q := range []string{
		"?flash=" + url.QueryEscape("Your session expired. Re-enter your password to continue."),
		"?reason=" + url.QueryEscape("Your session expired. Re-enter your password to continue."),
	} {
		if body := get(q); strings.Contains(body, "Re-enter your password") {
			t.Fatalf("login page reflected attacker text into a trusted banner (%s):\n%s", q, body)
		}
	}
}

// failingTOTPReader fails UserTOTP on demand, leaving every other store read
// working — the shape of a transient fault (SQLITE_BUSY, a cancelled context, a
// locked db during a backup) that a real *sqlite.Store cannot be made to
// produce in a test, because UserTOTP and UserByName read the same users row.
type failingTOTPReader struct {
	real totpReader
	fail bool
}

func (f *failingTOTPReader) UserTOTP(ctx context.Context, id int64) ([]byte, bool, int64, error) {
	if f.fail {
		return nil, false, 0, fmt.Errorf("database is locked")
	}
	return f.real.UserTOTP(ctx, id)
}

// TestEnrollGuardFailsClosed: the re-enrollment guard refuses to enroll when it
// cannot read the user's current second-factor state. Guessing "not enrolled"
// would fall through to SetUserTOTP, which resets totp_confirmed — silently
// disabling a working second factor, the exact thing the guard exists to
// prevent. A storage blip must not be able to turn 2FA off.
func TestEnrollGuardFailsClosed(t *testing.T) {
	frozen := time.Unix(1_700_000_000, 0)
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "gonetik.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	box, err := secret.LoadOrCreate(filepath.Join(t.TempDir(), "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	engine := jobs.New(st, nil, nil, slog.New(slog.DiscardHandler), 1)
	edition.Current().Configure(engine)
	engine.Box = box

	faulty := &failingTOTPReader{real: st}
	u := newUI(Config{
		Store: st, Engine: engine,
		Sessions: accountSessions{
			st: st, box: box, now: func() time.Time { return frozen },
			readTOTP: faulty.UserTOTP,
		},
		Logger:      slog.New(slog.DiscardHandler),
		Version:     "test",
		Now:         func() time.Time { return frozen },
		RunDetached: func(_ string, fn func(context.Context)) {},
	})

	root := chi.NewRouter()
	root.Mount("/ui", u.routes())
	srv := httptest.NewServer(root)
	defer srv.Close()

	ctx := context.Background()
	phc, err := passwd.Hash("hunter2hunter2")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateUser(ctx, "alice", phc, "admin"); err != nil {
		t.Fatal(err)
	}
	alice, _ := st.UserByName(ctx, "alice")

	post := func(path string) *http.Response {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+path, nil)
		req.Header.Set("X-CSRF-Token", "csrf-test")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// Enroll and confirm a real factor, with the store healthy.
	body := readBody(post("/ui/account/totp/enroll"))
	_, rest, ok := strings.Cut(body, `<code class="mono">`)
	if !ok {
		t.Fatal("no manual-entry key rendered")
	}
	key, _, _ := strings.Cut(rest, "<")
	seed, err := totp.ParseSecretKey(key)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/ui/account/totp/confirm",
		strings.NewReader("code="+totp.Code(seed, totp.Step(frozen))))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-CSRF-Token", "csrf-test")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	readBody(resp)
	if _, confirmed, _, _ := st.UserTOTP(ctx, alice.ID); !confirmed {
		t.Fatal("setup: TOTP was not confirmed")
	}

	// Now the guard's read fails. It must refuse, not fall through and enroll.
	faulty.fail = true
	resp = post("/ui/account/totp/enroll")
	readBody(resp)
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("enroll with an unreadable factor: status %d, want 500", resp.StatusCode)
	}

	faulty.fail = false
	if _, confirmed, _, _ := st.UserTOTP(ctx, alice.ID); !confirmed {
		t.Fatal("a storage error let the enroll guard fall through and silently " +
			"disabled a working second factor")
	}
}

// TestErrorRetargetsToFlash: fail() must retarget its banner to #flash, which
// is what makes an error visible at all (htmx discards 4xx bodies unless the
// beforeSwap handler in app.js opts them back in, and that handler keys on the
// retarget header). Scrolling the slot into view is app.js's job and is not
// covered here.
func TestErrorRetargetsToFlash(t *testing.T) {
	h, _ := userUI(t, time.Now())
	srv := httptest.NewServer(h)
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/ui/account/password",
		strings.NewReader("current=wrong&new=brand-new-password&confirm=brand-new-password"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("HX-Request", "true")
	req.Header.Set("X-CSRF-Token", "csrf-test")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body := readBody(resp)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status %d, want 403\n%s", resp.StatusCode, body)
	}
	if got := resp.Header.Get("HX-Retarget"); got != "#flash" {
		t.Fatalf("HX-Retarget = %q, want #flash (without it htmx never swaps the 4xx body "+
			"and the error renders nowhere at all)", got)
	}
	if got := resp.Header.Get("HX-Reswap"); got != "innerHTML" {
		t.Fatalf("HX-Reswap = %q, want innerHTML", got)
	}
}

// TestAvatarInitialIsRuneSafe: the sidebar avatar takes the first *rune* of the
// display name. Slicing the first byte splits a multi-byte name into a U+FFFD,
// and an empty name would be an out-of-range template error.
func TestAvatarInitialIsRuneSafe(t *testing.T) {
	root, _ := parseTemplates()
	fn := root.Lookup("layout")
	if fn == nil {
		t.Fatal("no layout template")
	}
	for _, tc := range []struct{ in, want string }{
		{"alice", "A"},
		{"Володимир", "В"}, // Cyrillic: two bytes per rune
		{"édouard", "É"},   // combining-free accent
		{"日本語", "日"},       // three bytes per rune
		{"", ""},           // must not panic or error
	} {
		got := initialOf(t, tc.in)
		if got != tc.want {
			t.Fatalf("initial(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// initialOf renders the initial template func the way layout.tmpl calls it.
func initialOf(t *testing.T, display string) string {
	t.Helper()
	root, _ := parseTemplates()
	tpl, err := root.Clone()
	if err != nil {
		t.Fatal(err)
	}
	tpl, err = tpl.New("t").Parse(`{{initial .}}`)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	if err := tpl.Execute(&b, display); err != nil {
		t.Fatalf("initial(%q) errored: %v", display, err)
	}
	return b.String()
}

func TestAccountPasswordConfirmation(t *testing.T) {
	h, st := userUI(t, time.Now())
	ctx := context.Background()
	before, err := st.UserByName(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	post := func(fields string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/ui/account/password?new=NewValue&confirm=NewValue",
			strings.NewReader("current=hunter2hunter2&"+fields))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-CSRF-Token", "csrf-test")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	for _, fields := range []string{
		"new=NewValue", "confirm=NewValue", "new=&confirm=", "new=short&confirm=short",
		"new=NewValue&confirm=", "new=NewValue&confirm=newValue", "new=NewValue&confirm=NewValue+",
		"new=NewValue%C3%A9&confirm=NewValuee%CC%81",
		"new=NewValue&new=NewValue&confirm=NewValue", "new=NewValue&new=Different&confirm=NewValue",
		"new=NewValue&confirm=NewValue&confirm=NewValue", "new=NewValue&confirm=NewValue&confirm=Different",
	} {
		w := post(fields)
		if w.Code != http.StatusBadRequest || strings.Contains(w.Body.String(), "NewValue") || strings.Contains(w.Body.String(), "hunter2hunter2") {
			t.Fatalf("expected a private refusal for %q, got HTTP %d", fields, w.Code)
		}
	}
	after, err := st.UserByName(ctx, "alice")
	if err != nil || after.PasswordHash != before.PasswordHash || after.SessionEpoch != before.SessionEpoch {
		t.Fatal("rejection changed password or session epoch")
	}
	if rows, err := st.ListAudit(ctx, sqlite.AuditFilter{}); err != nil || len(rows) != 0 {
		t.Fatal("unexpected audit on rejected change", err)
	}
	w := post("new=NewValue%2B+&confirm=%4EewValue%2B%20")
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/ui/login?reason=password-changed" {
		t.Fatal("missing sign-in redirect", w.Code)
	}
	after, err = st.UserByName(ctx, "alice")
	if err != nil || after.SessionEpoch != before.SessionEpoch+1 {
		t.Fatal("expected one session epoch change")
	}
	if valid, _, err := passwd.Verify(after.PasswordHash, "NewValue+ "); err != nil || !valid {
		t.Fatal("new password did not preserve exact characters")
	}
	if rows, err := st.ListAudit(ctx, sqlite.AuditFilter{}); err != nil || len(rows) != 1 || rows[0].Action != "auth.password_changed" || rows[0].Detail != "alice" {
		t.Fatal("expected a single password change audit", err)
	}
}

// TestAccountPasswordChangeRequiresCurrent: a wrong current password is
// refused and the stored hash is unchanged.
func TestAccountPasswordChangeRequiresCurrent(t *testing.T) {
	h, st := userUI(t, time.Now())
	srv := httptest.NewServer(h)
	defer srv.Close()
	before, _ := st.UserByName(context.Background(), "alice")

	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/ui/account/password",
		strings.NewReader("current=wrong&new=brand-new-password&confirm=brand-new-password"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-CSRF-Token", "csrf-test")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	readBody(resp)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong current password: status %d, want 403", resp.StatusCode)
	}
	after, _ := st.UserByName(context.Background(), "alice")
	if after.PasswordHash != before.PasswordHash {
		t.Fatal("password changed despite a wrong current password")
	}
}

// TestConfirmReplaysStagedFormValues: the confirm dialog posts only
// csrf+intent, so a handler that needs one of the original form's fields
// (a backup id, a password) must still see it on the confirmed request.
// Without the replay, restore fails with "choose a backup" — it was broken
// this way before the intent replay landed.
func TestConfirmReplaysStagedFormValues(t *testing.T) {
	h, st := testUI(t)
	ctx := context.Background()
	devID, err := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "10.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	post := func(body string) *http.Response {
		req, _ := http.NewRequest(http.MethodPost,
			fmt.Sprintf("%s/ui/devices/%d/restore", srv.URL, devID), strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("HX-Request", "true")
		req.Header.Set("X-CSRF-Token", "csrf-test")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// First POST carries backup_id and gets the confirm dialog back.
	body := readBody(post("backup_id=42"))
	_, rest, found := strings.Cut(body, `name="intent" value="`)
	if !found {
		t.Fatalf("no confirm dialog:\n%s", body)
	}
	intent, _, _ := strings.Cut(rest, `"`)

	// The confirmed POST carries only the intent — backup_id must be replayed.
	resp := post("intent=" + url.QueryEscape(intent))
	body = readBody(resp)
	if strings.Contains(body, "choose a backup") {
		t.Fatal("staged backup_id was not replayed onto the confirmed request")
	}
	if resp.StatusCode >= 400 {
		t.Fatalf("confirmed restore failed: %d\n%s", resp.StatusCode, body)
	}
}

// TestIntentCannotCrossResources: an intent is bound to the URL that minted it,
// not just to its action kind. A confirm staged for one device's restore must
// not execute against another device — same kind, wrong device, and an audit
// entry naming the wrong one.
func TestIntentCannotCrossResources(t *testing.T) {
	h, st := testUI(t)
	ctx := context.Background()
	dev1, err := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "10.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	dev2, err := st.CreateDevice(ctx, domain.Device{Name: "r2", Address: "10.0.0.2"})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	post := func(devID int64, body string) *http.Response {
		req, _ := http.NewRequest(http.MethodPost,
			fmt.Sprintf("%s/ui/devices/%d/restore", srv.URL, devID), strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("HX-Request", "true")
		req.Header.Set("X-CSRF-Token", "csrf-test")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// Stage a restore of backup 42 on device 1.
	body := readBody(post(dev1, "backup_id=42"))
	_, rest, found := strings.Cut(body, `name="intent" value="`)
	if !found {
		t.Fatalf("no confirm dialog:\n%s", body)
	}
	intent, _, _ := strings.Cut(rest, `"`)

	// Redeeming it against device 2 must be refused, not silently retargeted.
	resp := post(dev2, "intent="+url.QueryEscape(intent))
	body = readBody(resp)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("device 1's restore intent was accepted on device 2: %d\n%s", resp.StatusCode, body)
	}
}

// TestLogoutRequiresCSRF is a regression test: /ui/logout sat outside the
// session route group, so nothing verified the CSRF token the layout's form
// dutifully posts — any site could make a visitor's browser POST it and end
// their session. Logout is state-changing and is gated like any other.
func TestLogoutRequiresCSRF(t *testing.T) {
	h, _ := testUI(t)
	srv := httptest.NewServer(h)
	defer srv.Close()

	post := func(csrf string) int {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/ui/logout", nil)
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		// Do not follow the redirect a successful logout issues.
		client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	if code := post(""); code != http.StatusForbidden {
		t.Fatalf("cross-site logout without a CSRF token: want 403, got %d", code)
	}
	if code := post("csrf-test"); code != http.StatusSeeOther {
		t.Fatalf("logout with a valid CSRF token: want 303, got %d", code)
	}
}

// TestExpiredSessionRedirectsWholeWindow is a regression test: requireSession
// answered an unauthenticated request with a plain 303. XHR follows that
// transparently, keeping HX-Request set, so htmx received the login page's
// content block and swapped it into whatever the element targeted — a table
// body, a section, the modal. HX-Redirect navigates the window instead.
func TestExpiredSessionRedirectsWholeWindow(t *testing.T) {
	h := Handler(Config{
		Store: nil, Sessions: noSessions{}, Logger: slog.New(slog.DiscardHandler), Version: "test",
	})
	root := chi.NewRouter()
	root.Mount("/ui", h)
	srv := httptest.NewServer(root)
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/ui/devices", nil)
	req.Header.Set("HX-Request", "true")
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if loc := resp.Header.Get("HX-Redirect"); loc == "" {
		t.Fatalf("expired htmx request got status %d with no HX-Redirect; the login page would be swapped into a fragment target", resp.StatusCode)
	} else if !strings.Contains(loc, "/ui/login") {
		t.Fatalf("HX-Redirect = %q, want the login page", loc)
	}
}

// TestFirstVisitIsNotToldItsSessionExpired: only someone who actually had a
// session — a request from the running app, or one still carrying the session
// cookie — is told it expired. A first-time visitor typing /ui/ into the
// address bar never had one, and "your session expired" on first contact is a
// small lie that makes the app look broken.
func TestFirstVisitIsNotToldItsSessionExpired(t *testing.T) {
	h := Handler(Config{
		Sessions: noSessions{}, Logger: slog.New(slog.DiscardHandler), Version: "test",
	})
	root := chi.NewRouter()
	root.Mount("/ui", h)
	srv := httptest.NewServer(root)
	defer srv.Close()

	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	location := func(withCookie bool) string {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/ui/devices", nil)
		if withCookie {
			req.AddCookie(&http.Cookie{Name: SessionCookie, Value: "stale"})
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.Header.Get("Location")
	}

	if loc := location(false); strings.Contains(loc, "reason=expired") {
		t.Fatalf("a first-time visitor was told their session expired: %q", loc)
	}
	if loc := location(true); !strings.Contains(loc, "reason=expired") {
		t.Fatalf("a stale session cookie was not told it expired: %q", loc)
	}
}

// TestDeviceRemoveRequiresTypingTheName: removing a device deletes every
// snapshot and backup gonetik holds for it, and the Remove button sits next to
// buttons an operator presses all day — a dialog that takes a second click is
// answered by the same reflex that opened it. The name must be retyped, and
// the check must be the SERVER's: a phrase enforced only in JavaScript is not
// a guard, it is a suggestion.
func TestDeviceRemoveRequiresTypingTheName(t *testing.T) {
	h, st := testUI(t)
	ctx := context.Background()
	devID, err := st.CreateDevice(ctx, domain.Device{Name: "core1", Address: "10.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	path := fmt.Sprintf("/ui/devices/%d/remove", devID)

	post := func(form string) (int, string) {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+path, strings.NewReader(form))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("HX-Request", "true")
		req.Header.Set("X-CSRF-Token", "csrf-test")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, readBody(resp)
	}

	// Step 1: the dialog asks for the name and carries the intent.
	_, body := post("")
	if !strings.Contains(body, `data-confirm-phrase="core1"`) {
		t.Fatalf("confirm dialog does not ask for the device name:\n%s", body)
	}
	// The Confirm button must not be disabled in the markup — without JS
	// nothing would re-enable it.
	if strings.Contains(body, "data-confirm-submit disabled") {
		t.Fatal("Confirm is disabled in the HTML; a no-JS operator could never confirm")
	}
	_, rest, found := strings.Cut(body, `name="intent" value="`)
	if !found {
		t.Fatalf("no intent in the dialog:\n%s", body)
	}
	intent, _, _ := strings.Cut(rest, `"`)

	// Step 2: confirming with the WRONG text must not remove the device, even
	// though the intent itself is valid — this is the click-click mistake.
	post("intent=" + url.QueryEscape(intent) + "&confirm_text=" + url.QueryEscape("core2"))
	if _, err := st.GetDevice(ctx, devID); err != nil {
		t.Fatal("the device was removed despite the typed name not matching")
	}

	// A mismatch re-mints the intent rather than burning it, so the operator
	// can fix a typo — grab the fresh one and confirm properly.
	_, body = post("")
	_, rest, _ = strings.Cut(body, `name="intent" value="`)
	intent, _, _ = strings.Cut(rest, `"`)
	post("intent=" + url.QueryEscape(intent) + "&confirm_text=core1")
	if _, err := st.GetDevice(ctx, devID); err == nil {
		t.Fatal("the device survived a correctly-typed confirmation")
	}
}

// TestSortIndicatorSlotIsAlwaysRendered is a regression test for a layout jump:
// the ▲/▼ indicator used to be rendered only on the sorted column, so clicking
// a header widened it — and the column, plus everything right of it, slid
// sideways out from under the cursor that had just clicked it. Every sortable
// header now carries the slot whether or not it is the active sort; the CSS
// gives it a fixed width.
func TestSortIndicatorSlotIsAlwaysRendered(t *testing.T) {
	h, st := testUI(t)
	if _, err := st.CreateDevice(context.Background(), domain.Device{Name: "r1", Address: "10.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	// Four sortable columns: name, status, version, last_seen. The count must
	// not depend on which one is currently sorted.
	const sortableColumns = 4
	for _, q := range []string{"", "?sort=status&dir=desc", "?sort=version&dir=asc"} {
		resp, err := http.Get(srv.URL + "/ui/devices" + q)
		if err != nil {
			t.Fatal(err)
		}
		body := readBody(resp)
		if n := strings.Count(body, `class="sort-ind"`); n != sortableColumns {
			t.Fatalf("devices%s renders %d sort-indicator slots, want %d — an unreserved slot makes the column jump when sorted", q, n, sortableColumns)
		}
	}
}

// TestDeviceHidesDeferredWGNavigation also covers devices with stored WG peers.
func TestDeviceHidesDeferredWGNavigation(t *testing.T) {
	h, st := userUI(t, time.Now())
	ctx := context.Background()
	devID, err := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "10.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	profID, err := st.UpsertWGProfile(ctx, devID, "wg0", 13231, "pubkey", "10.99.0.1/24", "vpn.example.net")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.InsertWGPeer(ctx, domain.WGPeer{ProfileID: profID, Name: "peer1", ClientAddress: "10.99.0.2/32"}, nil); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(h)
	defer srv.Close()
	resp, err := http.Get(fmt.Sprintf("%s/ui/devices/%d", srv.URL, devID))
	if err != nil {
		t.Fatal(err)
	}
	body := readBody(resp)
	for _, hidden := range []string{`id="tabbtn-wg"`, `id="tab-wg"`, `/wg-peers/`} {
		if strings.Contains(body, hidden) {
			t.Fatalf("device exposes deferred WireGuard controls: %s", hidden)
		}
	}
}

// TestDevicesTableSSERefreshTarget: the fleet table refreshes itself on
// sse:device.status. htmx only understands "this" bare or the
// closest/find/next/previous prefixes — "this tbody" raises targetError and
// the refresh request is never issued, so pin the exact attribute.
func TestDevicesTableSSERefreshTarget(t *testing.T) {
	h, st := testUI(t)
	ctx := context.Background()
	if _, err := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "10.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/ui/devices")
	if err != nil {
		t.Fatal(err)
	}
	body := readBody(resp)
	if !strings.Contains(body, `hx-target="find tbody"`) {
		t.Fatal(`devices table lost its hx-target="find tbody" SSE refresh wiring`)
	}
}

func readBody(resp *http.Response) string {
	defer resp.Body.Close()
	var b strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			break
		}
	}
	return b.String()
}
