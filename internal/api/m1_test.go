package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/BlackVS/gonetik/internal/capability"
	"github.com/BlackVS/gonetik/internal/edition"
	"github.com/BlackVS/gonetik/internal/notify"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/events"
	"github.com/BlackVS/gonetik/internal/jobs"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/snapshot"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

func newBox(t *testing.T) *secret.Box {
	t.Helper()
	box, err := secret.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	return box
}

type restClient struct {
	t     *testing.T
	base  string
	token string
}

func (c restClient) do(method, path, body string) *http.Response {
	c.t.Helper()
	req, _ := http.NewRequest(method, c.base+path, bytes.NewBufferString(body))
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	return resp
}

func (c restClient) expect(method, path, body string, want int) *http.Response {
	c.t.Helper()
	resp := c.do(method, path, body)
	if resp.StatusCode != want {
		var e struct{ Error string }
		_ = json.NewDecoder(resp.Body).Decode(&e)
		c.t.Fatalf("%s %s: want %d, got %d (%s)", method, path, want, resp.StatusCode, e.Error)
	}
	return resp
}

// TestDeviceAndCredentialLifecycleOverREST pins CLI parity for the inventory
// surface: POST /devices creates the device AND its credential exactly like
// `device add` (same fleet.AddDevice), PATCH covers set-address/set-tags,
// credentials never leak secrets and refuse deletion while referenced.
func TestDeviceAndCredentialLifecycleOverREST(t *testing.T) {
	s, st := newTestServer(t)
	s.Engine = jobs.New(st, nopDialer{}, nil, slog.New(slog.DiscardHandler), 1)
	s.Engine.Box = newBox(t)
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	ctx := context.Background()
	admin := restClient{t, srv.URL, mintToken(t, st, []string{"admin"})}
	readOnly := restClient{t, srv.URL, mintToken(t, st, []string{"read"})}

	// Onboard with an inline credential — the parity-critical path.
	resp := admin.expect("POST", "/api/v1/devices",
		`{"name":"r1","address":"10.0.0.1","username":"gonetik","password":"pw","tags":["edge"]}`, http.StatusCreated)
	var created struct {
		ID           int64 `json:"id"`
		CredentialID int64 `json:"credential_id"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&created)
	if created.ID == 0 || created.CredentialID == 0 {
		t.Fatalf("create: %+v", created)
	}
	dev, err := st.GetDevice(ctx, created.ID)
	if err != nil || dev.CredentialID != created.CredentialID || dev.Port != 22 {
		t.Fatalf("stored device: %+v err=%v", dev, err)
	}
	// The credential is sealed and openable — exactly what the CLI produces.
	_, username, sealed, err := st.CredentialCipher(ctx, created.CredentialID)
	if err != nil || username != "gonetik" {
		t.Fatalf("credential cipher: user=%q err=%v", username, err)
	}
	if _, err := s.Engine.Box.Open(sealed, secret.CredentialAAD(created.CredentialID)); err != nil {
		t.Fatalf("credential not openable under id-bound AAD: %v", err)
	}

	readOnly.expect("POST", "/api/v1/devices", `{"name":"r2","address":"x"}`, http.StatusForbidden)
	admin.expect("POST", "/api/v1/devices", `{"name":"r3","address":"x","username":"u"}`, http.StatusBadRequest) // no secret

	// PATCH: address+port and tags (pinned key would carry over).
	admin.expect("PATCH", fmt.Sprintf("/api/v1/devices/%d", created.ID),
		`{"address":"10.9.9.9","port":2222,"tags":["edge","lab"]}`, http.StatusOK)
	dev, _ = st.GetDevice(ctx, created.ID)
	if dev.Address != "10.9.9.9" || dev.Port != 2222 || len(dev.Tags) != 2 {
		t.Fatalf("patched device: %+v", dev)
	}
	admin.expect("PATCH", fmt.Sprintf("/api/v1/devices/%d", created.ID), `{}`, http.StatusBadRequest)
	admin.expect("GET", fmt.Sprintf("/api/v1/devices/%d", created.ID), "", http.StatusOK)
	admin.expect("POST", fmt.Sprintf("/api/v1/devices/%d/trust-hostkey", created.ID), "", http.StatusOK)

	// Credentials: list metadata, rotate, delete-refusal while referenced.
	resp = admin.expect("GET", "/api/v1/credentials", "", http.StatusOK)
	raw, _ := json.Marshal(resp.Body)
	if bytes.Contains(raw, []byte("pw")) {
		t.Fatal("credential list leaked a secret")
	}
	admin.expect("PATCH", fmt.Sprintf("/api/v1/credentials/%d", created.CredentialID),
		`{"password":"rotated"}`, http.StatusOK)
	admin.expect("DELETE", fmt.Sprintf("/api/v1/credentials/%d", created.CredentialID), "", http.StatusConflict)
	admin.expect("POST", "/api/v1/credentials", `{"name":"spare","username":"u","password":"p"}`, http.StatusCreated)
	cid, _ := st.CredentialByName(ctx, "spare")
	admin.expect("DELETE", fmt.Sprintf("/api/v1/credentials/%d", cid), "", http.StatusOK)
}

// TestTokenMintAndJobCRUDOverREST: POST /tokens returns a working secret
// exactly once; job definitions validate like the CLI and delete via intent.
func TestTokenMintAndJobCRUDOverREST(t *testing.T) {
	s, st := newTestServer(t)
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	admin := restClient{t, srv.URL, mintToken(t, st, []string{"admin"})}

	resp := admin.expect("POST", "/api/v1/tokens", `{"name":"ci","scopes":["read"],"expires":"720h"}`, http.StatusCreated)
	var mint struct{ Token string }
	_ = json.NewDecoder(resp.Body).Decode(&mint)
	if !strings.HasPrefix(mint.Token, "gntk_") {
		t.Fatalf("minted token: %q", mint.Token)
	}
	minted := restClient{t, srv.URL, mint.Token}
	minted.expect("GET", "/api/v1/devices", "", http.StatusOK)
	minted.expect("GET", "/api/v1/tokens", "", http.StatusForbidden) // read scope only
	admin.expect("POST", "/api/v1/tokens", `{"name":"bad","expires":"yesterday"}`, http.StatusBadRequest)

	// Jobs: CLI-equivalent validation.
	admin.expect("POST", "/api/v1/jobs", `{"name":"n","kind":"bogus","cron":"0 2 * * *"}`, http.StatusBadRequest)
	admin.expect("POST", "/api/v1/jobs", `{"name":"n","kind":"config_backup","cron":"not-cron"}`, http.StatusBadRequest)
	resp = admin.expect("POST", "/api/v1/jobs",
		`{"name":"nightly","kind":"config_backup","cron":"0 2 * * *","params":{"sensitive":"true"}}`, http.StatusCreated)
	var job struct {
		JobID int64 `json:"job_id"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&job)

	admin.expect("GET", "/api/v1/jobs", "", http.StatusOK)
	admin.expect("PATCH", fmt.Sprintf("/api/v1/jobs/%d", job.JobID), `{"enabled":false}`, http.StatusOK)
	def, err := st.JobDefByID(context.Background(), job.JobID)
	if err != nil || def.Enabled {
		t.Fatalf("job after disable: %+v err=%v", def, err)
	}

	// Delete is a two-step intent, like the CLI's --confirm.
	resp = admin.expect("DELETE", fmt.Sprintf("/api/v1/jobs/%d", job.JobID), `{}`, http.StatusOK)
	var mintIntent struct{ Intent string }
	_ = json.NewDecoder(resp.Body).Decode(&mintIntent)
	if mintIntent.Intent == "" {
		t.Fatal("no intent minted")
	}
	admin.expect("DELETE", fmt.Sprintf("/api/v1/jobs/%d", job.JobID),
		fmt.Sprintf(`{"intent":%q}`, mintIntent.Intent), http.StatusOK)
	if _, err := st.JobDefByID(context.Background(), job.JobID); err == nil {
		t.Fatal("job still exists after confirmed delete")
	}
}

// TestSensitiveSnapshotBodyRequiresAdmin is a regression test: a snapshot
// captured with show-sensitive carries cleartext secrets, and the MCP server
// refuses to serve those bodies on the promise that the REST reader is
// admin-gated. The read scope keeps the metadata but must never receive the
// body — nor a diff derived from it, which reproduces the secrets line by
// line.
func TestSensitiveSnapshotBodyRequiresAdmin(t *testing.T) {
	s, st := newTestServer(t)
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	ctx := context.Background()
	read := restClient{t, srv.URL, mintToken(t, st, []string{"read"})}
	admin := restClient{t, srv.URL, mintToken(t, st, []string{"admin"})}

	devID, _ := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	seed := func(body string, sensitive bool) int64 {
		id, err := st.InsertSnapshot(ctx, domain.ConfigSnapshot{
			DeviceID: devID, SHA256: body, Reason: domain.ReasonManual, Sensitive: sensitive,
		}, snapshot.Compress(body), snapshot.Compress(body))
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	plain := seed("/ip pool\nadd name=a ranges=1.1.1.1\n", false)
	secret := seed("/interface wireguard\nadd name=wg0 private-key=\"cleartext-key\"\n", true)

	// Metadata stays readable; the body and every diff touching it do not.
	read.expect("GET", fmt.Sprintf("/api/v1/snapshots/%d", secret), "", http.StatusOK)
	read.expect("GET", fmt.Sprintf("/api/v1/snapshots/%d?body=raw", secret), "", http.StatusForbidden)
	read.expect("GET", fmt.Sprintf("/api/v1/snapshots/%d?body=canonical", secret), "", http.StatusForbidden)
	read.expect("GET", fmt.Sprintf("/api/v1/devices/%d/snapshot-diff?old=%d&new=%d", devID, plain, secret), "", http.StatusForbidden)
	read.expect("GET", fmt.Sprintf("/api/v1/diff?old=%d&new=%d", plain, secret), "", http.StatusForbidden)

	// An ordinary snapshot's body stays on the read scope, and admin reads
	// everything — the gate must not overshoot.
	read.expect("GET", fmt.Sprintf("/api/v1/snapshots/%d?body=raw", plain), "", http.StatusOK)
	admin.expect("GET", fmt.Sprintf("/api/v1/snapshots/%d?body=raw", secret), "", http.StatusOK)
	admin.expect("GET", fmt.Sprintf("/api/v1/diff?old=%d&new=%d", plain, secret), "", http.StatusOK)
	path := fmt.Sprintf("/api/v1/devices/%d/snapshot-diff", devID)
	admin.expect("GET", path, "", http.StatusBadRequest)
	checkPair := func(c restClient, query string, oldID, newID int64) {
		t.Helper()
		resp := c.expect("GET", path+query, "", http.StatusOK)
		var got struct {
			Old int64 `json:"old_id"`
			New int64 `json:"new_id"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&got); err != nil || got.Old != oldID || got.New != newID {
			t.Fatalf("pair %+v, want %d and %d, decode error %v", got, oldID, newID, err)
		}
	}
	latestPlain := seed("/ip pool\nadd name=b\n", false)
	checkPair(read, "", plain, latestPlain)
	checkPair(read, fmt.Sprintf("?old=%d", secret), plain, latestPlain)
	latestSensitive := seed("/ip pool\nadd name=c\n", true)
	read.expect("GET", path, "", http.StatusForbidden)
	checkPair(admin, "", secret, latestSensitive)
	checkPair(admin, fmt.Sprintf("?old=%d&new=%d", plain, secret), plain, secret)
}

// TestDashboardVersionCrossDiffAndPagination covers the aggregate/read
// surfaces added for the GUI.
func TestDashboardVersionCrossDiffAndPagination(t *testing.T) {
	s, st := newTestServer(t)
	s.Version = VersionInfo{Version: "1.2.3", Commit: "abc", Date: "2026-07-11"}
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	ctx := context.Background()
	read := restClient{t, srv.URL, mintToken(t, st, []string{"read"})}

	d1, _ := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	d2, _ := st.CreateDevice(ctx, domain.Device{Name: "r2", Address: "y"})
	seed := func(dev int64, body string) int64 {
		id, err := st.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: dev, SHA256: body, Reason: domain.ReasonManual},
			snapshot.Compress(body), snapshot.Compress(body))
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	s1 := seed(d1, "/ip pool\nadd name=a ranges=1.1.1.1\n")
	seed(d1, "/ip pool\nadd name=a ranges=3.3.3.3\n")
	seed(d1, "/ip pool\nadd name=a ranges=4.4.4.4\n")
	s2 := seed(d2, "/ip pool\nadd name=a ranges=2.2.2.2\n")

	// Version.
	resp := read.expect("GET", "/api/v1/version", "", http.StatusOK)
	var v VersionInfo
	_ = json.NewDecoder(resp.Body).Decode(&v)
	if v.Version != "1.2.3" || v.GoVersion == "" {
		t.Fatalf("version: %+v", v)
	}

	// Dashboard aggregates.
	resp = read.expect("GET", "/api/v1/dashboard", "", http.StatusOK)
	var dash sqlite.DashboardStats
	_ = json.NewDecoder(resp.Body).Decode(&dash)
	if dash.Devices.Total != 2 || dash.BackupAge.Fresh24h != 2 {
		t.Fatalf("dashboard: %+v", dash)
	}
	if len(dash.BackupCoverage) != 2 || dash.CoverageAt.IsZero() {
		t.Fatalf("dashboard coverage missing: %+v", dash)
	}
	for _, d := range dash.BackupCoverage {
		if len(d.Artifacts) != 1 || d.Artifacts[0].Type != "plain" || d.EffectiveSchedules != 0 {
			t.Fatalf("manual artifacts imply scheduled coverage: %+v", d)
		}
	}

	// Cross-device diff labels both sides.
	resp = read.expect("GET", fmt.Sprintf("/api/v1/diff?old=%d&new=%d", s1, s2), "", http.StatusOK)
	var diff struct {
		Old  struct{ Device string }
		New  struct{ Device string }
		Diff string
	}
	_ = json.NewDecoder(resp.Body).Decode(&diff)
	if diff.Old.Device != "r1" || diff.New.Device != "r2" || !strings.Contains(diff.Diff, "/ip pool") {
		t.Fatalf("cross diff: %+v", diff)
	}
	read.expect("GET", "/api/v1/diff?old=1", "", http.StatusBadRequest)
	read.expect("GET", "/api/v1/diff?old=1&new=99999", "", http.StatusNotFound)

	// Pagination: window + total.
	resp = read.expect("GET", fmt.Sprintf("/api/v1/devices/%d/snapshots?limit=2&offset=1", d1), "", http.StatusOK)
	if got := resp.Header.Get("X-Total-Count"); got != "3" {
		t.Fatalf("X-Total-Count: %q", got)
	}
	var snaps []domain.ConfigSnapshot
	_ = json.NewDecoder(resp.Body).Decode(&snaps)
	if len(snaps) != 2 {
		t.Fatalf("page size: %d", len(snaps))
	}
	for _, sn := range snaps {
		if sn.CheckedAt.IsZero() || !sn.CheckedAt.Equal(sn.TakenAt) {
			t.Fatalf("snapshot API lost initial check time: %+v", sn)
		}
	}
	read.expect("GET", "/api/v1/devices?limit=0", "", http.StatusBadRequest)
}

// TestSessionLoginFlow: token -> cookie -> CSRF-gated mutation -> logout,
// plus the failed-login rate limit.
func TestSessionLoginFlow(t *testing.T) {
	s, st := newTestServer(t)
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	adminSecret := mintToken(t, st, []string{"admin"})

	login := func(token string) *http.Response {
		t.Helper()
		resp, err := http.Post(srv.URL+"/api/v1/login", "application/json",
			strings.NewReader(fmt.Sprintf(`{"token":%q}`, token)))
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	if resp := login("gntk_wrong"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad login: want 401, got %d", resp.StatusCode)
	}
	resp := login(adminSecret)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login: want 200, got %d", resp.StatusCode)
	}
	var lr struct {
		Actor string   `json:"actor"`
		CSRF  string   `json:"csrf_token"`
		Scope []string `json:"scopes"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&lr)
	var cookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookie {
			cookie = c
		}
	}
	if cookie == nil || !cookie.HttpOnly || lr.CSRF == "" {
		t.Fatalf("login response: cookie=%+v csrf=%q", cookie, lr.CSRF)
	}

	doCookie := func(method, path, body, csrf string) *http.Response {
		t.Helper()
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		req.AddCookie(cookie)
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	if resp := doCookie("GET", "/api/v1/devices", "", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("cookie GET: want 200, got %d", resp.StatusCode)
	}
	if resp := doCookie("POST", "/api/v1/groups", `{"name":"edge"}`, ""); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("mutation without CSRF: want 403, got %d", resp.StatusCode)
	}
	if resp := doCookie("POST", "/api/v1/groups", `{"name":"edge"}`, lr.CSRF); resp.StatusCode != http.StatusCreated {
		t.Fatalf("mutation with CSRF: want 201, got %d", resp.StatusCode)
	}

	// Logout is state-changing, so it is CSRF-protected like any other
	// mutation: without the token a cross-site POST could force a logout.
	if resp := doCookie("POST", "/api/v1/logout", "", ""); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("logout without CSRF: want 403, got %d", resp.StatusCode)
	}
	// With the token it kills the session.
	if resp := doCookie("POST", "/api/v1/logout", "", lr.CSRF); resp.StatusCode != http.StatusOK {
		t.Fatalf("logout: %d", resp.StatusCode)
	}
	if resp := doCookie("GET", "/api/v1/devices", "", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("cookie after logout: want 401, got %d", resp.StatusCode)
	}

	// Failed-login rate limit trips after loginBurst failures.
	for i := 0; i < loginBurst; i++ {
		_ = login("gntk_wrong")
	}
	if resp := login(adminSecret); resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("rate limit: want 429, got %d", resp.StatusCode)
	}
}

// TestRevokedTokenKillsItsSessions is a regression test: a browser session
// minted from an API token must die when that token is revoked — revocation
// is an incident-response control, and a session that outlives it by up to
// the 12h sliding TTL defeats the point.
func TestRevokedTokenKillsItsSessions(t *testing.T) {
	s, st := newTestServer(t)
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	secret := mintToken(t, st, []string{"admin"})

	resp, err := http.Post(srv.URL+"/api/v1/login", "application/json",
		strings.NewReader(fmt.Sprintf(`{"token":%q}`, secret)))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login: %d", resp.StatusCode)
	}
	var lr struct {
		Actor string `json:"actor"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&lr)
	var cookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookie {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("no session cookie")
	}

	get := func() int {
		req, _ := http.NewRequest("GET", srv.URL+"/api/v1/devices", nil)
		req.AddCookie(cookie)
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		return r.StatusCode
	}
	if code := get(); code != http.StatusOK {
		t.Fatalf("session before revocation: want 200, got %d", code)
	}
	if err := st.DeleteToken(context.Background(), strings.TrimPrefix(lr.Actor, "web:")); err != nil {
		t.Fatal(err)
	}
	if code := get(); code != http.StatusUnauthorized {
		t.Fatalf("session after token revocation: want 401, got %d", code)
	}
}

// TestEventStreamDeliversEngineEvents drives the SSE endpoint end to end:
// an engine emission must arrive as a typed SSE frame.
func TestEventStreamDeliversEngineEvents(t *testing.T) {
	s, st := newTestServer(t)
	s.Engine = jobs.New(st, nopDialer{}, nil, slog.New(slog.DiscardHandler), 1)
	s.Engine.Events = events.New()
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	read := mintToken(t, st, []string{"read"})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/v1/events", nil)
	req.Header.Set("Authorization", "Bearer "+read)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("content type: %q", ct)
	}

	// Give the subscriber a moment to register, then publish.
	go func() {
		time.Sleep(100 * time.Millisecond)
		s.Engine.Events.Publish(events.Event{Type: events.TypeSnapshot, DeviceID: 7, SnapshotID: 42})
	}()

	scanner := bufio.NewScanner(resp.Body)
	var eventLine, dataLine string
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "event: ") {
			eventLine = line
		}
		if strings.HasPrefix(line, "data: ") {
			dataLine = line
			break
		}
	}
	if eventLine != "event: "+events.TypeSnapshot {
		t.Fatalf("event line: %q (scan err %v)", eventLine, scanner.Err())
	}
	var ev events.Event
	if err := json.Unmarshal([]byte(strings.TrimPrefix(dataLine, "data: ")), &ev); err != nil || ev.SnapshotID != 42 {
		t.Fatalf("data: %q err=%v", dataLine, err)
	}
}

func TestNotificationChannelDiscovery(t *testing.T) {
	s, st := newTestServer(t)
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	const path = "/api/v1/notification-channels"
	anonymous, err := http.Get(srv.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	anonymous.Body.Close()
	if anonymous.StatusCode != 401 {
		t.Fatal(anonymous.StatusCode)
	}
	client := restClient{t, srv.URL, mintToken(t, st, []string{"read"})}
	response := client.expect("GET", path, "", 200)
	defer response.Body.Close()
	var list notify.ChannelList
	if err := json.NewDecoder(response.Body).Decode(&list); err != nil {
		t.Fatal(err)
	}
	root := edition.Current()
	if list.Channels == nil {
		t.Fatal("null list")
	}
	for _, id := range []string{"email", "telegram", "webhook", "EMAIL", "absent"} {
		status := 404
		if root.Notifications.Has(capability.ID("notify." + id)) {
			status = 200
		}
		resp := client.expect("GET", path+"/"+id, "", status)
		defer resp.Body.Close()
		if status == 200 {
			var one notify.ChannelList
			if err := json.NewDecoder(resp.Body).Decode(&one); err != nil || len(one.Channels) != 1 || one.Channels[0].ID != id {
				t.Fatalf("%s: %v", id, err)
			}
		} else {
			var fail map[string]string
			if err := json.NewDecoder(resp.Body).Decode(&fail); err != nil || fail["error"] != "notification channel unavailable" {
				t.Fatal(fail, err)
			}
		}
	}
	want, _ := root.Notifications.Channels(nil)
	a, _ := json.Marshal(list)
	b, _ := json.Marshal(want)
	if !bytes.Equal(a, b) {
		t.Fatal(string(a))
	}
}
