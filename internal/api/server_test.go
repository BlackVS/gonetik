package api

import (
	"context"
	"fmt"
	"github.com/BlackVS/gonetik/internal/edition"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/BlackVS/gonetik/internal/jobs"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

func newTestServer(t *testing.T) (*Server, *sqlite.Store) {
	t.Helper()
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "gonetik.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return &Server{PasskeyFactory: edition.Current().Passkeys, Store: st, Logger: slog.Default(), Box: newBox(t)}, st
}

var mintTokenSeq int

func mintToken(t *testing.T, st *sqlite.Store, scopes []string) string {
	t.Helper()
	mintTokenSeq++
	name := fmt.Sprintf("%s-token-%d", scopes[0], mintTokenSeq)
	raw := "test-" + name
	if err := st.CreateToken(context.Background(), name, HashToken(raw), scopes, nil); err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestAuthRejectsMissingOrInvalidToken(t *testing.T) {
	s, _ := newTestServer(t)
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/devices", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no token: want 401, got %d", resp.StatusCode)
	}

	req, _ = http.NewRequest(http.MethodGet, srv.URL+"/api/v1/devices", nil)
	req.Header.Set("Authorization", "Bearer bogus")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad token: want 401, got %d", resp.StatusCode)
	}
}

// The intent-store mechanics test lives with the code in the gosec2fa
// module (and internal/vendorcheck pins the semantics gonetik relies on).

// TestWriteEngineErrClassifiesDeviceUnreachable is a regression test for
// inconsistent HTTP status mapping across handlers: an error wrapping
// jobs.ErrDeviceUnreachable (a dial failure somewhere in the engine call
// chain) must map to 502 Bad Gateway regardless of which handler's fallback
// status it would otherwise get, while a plain error still gets that
// handler-specific fallback.
func TestWriteEngineErrClassifiesDeviceUnreachable(t *testing.T) {
	s, _ := newTestServer(t)
	w := httptest.NewRecorder()
	s.writeEngineErr(w, fmt.Errorf("dial %s: %w: connection refused", "10.0.0.1", jobs.ErrDeviceUnreachable), http.StatusBadRequest)
	if w.Code != http.StatusBadGateway {
		t.Fatalf("device-unreachable error: want 502, got %d", w.Code)
	}

	w = httptest.NewRecorder()
	s.writeEngineErr(w, fmt.Errorf("change plan has no commands"), http.StatusBadRequest)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("plain error: want the handler's fallback 400, got %d", w.Code)
	}
}

// TestScopeEnforcement is a regression test for the scoped-bearer-token gap:
// TokenByHash's scopes were previously read but never checked, so any valid
// token could call mutating endpoints regardless of its scopes.
func TestScopeEnforcement(t *testing.T) {
	s, st := newTestServer(t)
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()

	readTok := mintToken(t, st, []string{"read"})
	adminTok := mintToken(t, st, []string{"read", "admin"})

	get := func(tok, path string) int {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode
	}
	post := func(tok, path string) int {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode
	}

	if code := get(readTok, "/api/v1/devices"); code != http.StatusOK {
		t.Errorf("read token on read route: want 200, got %d", code)
	}
	if code := post(readTok, "/api/v1/devices/1/backup"); code != http.StatusForbidden {
		t.Errorf("read token on admin route: want 403, got %d", code)
	}
	// Engine is nil in this test, so an admin-scoped token clears the scope
	// check and fails later (503) rather than being rejected for scope (403).
	if code := post(adminTok, "/api/v1/devices/1/backup"); code == http.StatusForbidden {
		t.Errorf("admin token on admin route: got 403, should have passed the scope check")
	}
}

// TestListRunsValidatesLimit is a regression test: an invalid ?limit= used
// to be silently treated as "0" (ListRuns' own default), indistinguishable
// from the caller simply not specifying one at all.
func TestListRunsValidatesLimit(t *testing.T) {
	s, st := newTestServer(t)
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	tok := mintToken(t, st, []string{"read"})

	get := func(path string) int {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode
	}

	if code := get("/api/v1/runs"); code != http.StatusOK {
		t.Errorf("no limit specified: want 200, got %d", code)
	}
	if code := get("/api/v1/runs?limit=10"); code != http.StatusOK {
		t.Errorf("valid limit: want 200, got %d", code)
	}
	if code := get("/api/v1/runs?limit=not-a-number"); code != http.StatusBadRequest {
		t.Errorf("invalid limit: want 400, got %d", code)
	}
}
