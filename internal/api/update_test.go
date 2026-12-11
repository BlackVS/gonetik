package api

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/jobs"
)

// A target the caller mistyped is the caller's error, not the server's.
//
// Compliance refuses a version it cannot parse (answering 0/N would make a
// fully patched fleet look entirely unpatched). That refusal reaches the API,
// and mapping it to 500 "storage error" would blame the database for a typo
// and hide the one thing the refusal exists to say. jobs.ErrBadInput is what
// carries the distinction across the boundary.
func TestComplianceRejectsAnUnreadableTargetWithTheReason(t *testing.T) {
	s, st := newTestServer(t)
	s.Engine = jobs.New(st, nopDialer{}, nil, slog.New(slog.DiscardHandler), 1)
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	tok := mintToken(t, st, []string{"read"})

	get := func(query string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/compliance"+query, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	code, body := get("?target=7.24..2")
	if code != http.StatusBadRequest {
		t.Errorf("GET /compliance?target=7.24..2 = %d, want 400: the caller's typo is not a "+
			"server fault, and 5xx pages whoever is on call", code)
	}
	if !strings.Contains(body, "7.24..2") {
		t.Errorf("the 400 body does not name the target that was refused: %s", body)
	}
	if strings.Contains(body, "storage") {
		t.Errorf("the response blames storage for the caller's input: %s", body)
	}

	// A target it CAN read still reports, and so does no target at all.
	if code, body := get("?target=7.24.2"); code != http.StatusOK {
		t.Errorf("a readable target = %d (%s), want 200", code, body)
	}
	if code, body := get(""); code != http.StatusOK {
		t.Errorf("no target at all = %d (%s), want 200 — an unpinned report is legitimate", code, body)
	}
}
