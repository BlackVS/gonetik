package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
)

// A release chain is written to the router with `/system/package/update/set
// channel=...` and the router KEEPS it, so every endpoint that accepts one is
// writing persistent state to a live device.
//
// The CLI and the web UI validated theirs; the REST API — the same operations
// over HTTP, and the surface an automation actually drives — validated none of
// the four, which is how "every surface checks" was true of the code a person
// types and false of the one a script calls.
func TestEveryAPIEndpointThatWritesAChainValidatesIt(t *testing.T) {
	s, st := newTestServer(t)
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	ctx := context.Background()

	id, err := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x", Driver: "routeros"})
	if err != nil {
		t.Fatal(err)
	}
	tok := mintToken(t, st, []string{"admin"})

	do := func(method, path, body string) (int, string) {
		var rdr *strings.Reader
		if body == "" {
			rdr = strings.NewReader("")
		} else {
			rdr = strings.NewReader(body)
		}
		req, _ := http.NewRequest(method, srv.URL+path, rdr)
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		buf := make([]byte, 2048)
		n, _ := resp.Body.Read(buf)
		return resp.StatusCode, string(buf[:n])
	}

	for _, tc := range []struct {
		name, method, path, body string
	}{
		{"update check", http.MethodGet,
			fmt.Sprintf("/api/v1/devices/%d/update-check?channel=stabel", id), ""},
		{"device update", http.MethodPost,
			fmt.Sprintf("/api/v1/devices/%d/update", id), `{"channel":"stabel"}`},
		{"campaign create", http.MethodPost, "/api/v1/campaigns",
			`{"name":"q3","target_version":"7.24.2","channel":"stabel"}`},
		// The scheduled one writes the chain on EVERY tick, not once.
		{"job create", http.MethodPost, "/api/v1/jobs",
			`{"name":"nightly","kind":"update_check","cron":"0 2 * * *","params":{"channel":"stabel"}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, body := do(tc.method, tc.path, tc.body)
			// Refused, and for THIS reason. Asserting the exact 400 would also
			// freeze the order of this handler's guards against the
			// engine-unavailable check, which is not what this test is about.
			if status < 400 {
				t.Errorf("status %d: an unknown chain was accepted, reached the device, and stays there\n%s",
					status, body)
			}
			if !strings.Contains(body, "stabel") {
				t.Errorf("status %d, and the refusal does not quote what was sent, so it was refused for "+
					"some other reason: %s", status, body)
			}
		})
	}
}

// And the guard must not refuse the chains the API is supposed to accept, or
// --channel stops working over HTTP.
func TestAPIAcceptsEveryKnownChain(t *testing.T) {
	s, _ := newTestServer(t)
	for _, c := range append(domain.ChainNames(), "") {
		rec := httptest.NewRecorder()
		if s.badChain(rec, c) {
			t.Errorf("badChain(%q) refused a chain gonetik knows: %s", c, rec.Body.String())
		}
	}
}

// Switching a device's release chain is a persistent device change, and every
// other one of those needs the admin scope. This route does not — it is
// read-scoped, because a check with no chain really is a read — so the write
// has to be refused inside the handler.
//
// Validating the VALUE was never the whole question: a read token naming a
// known-good chain still repointed a production router, and the next unpinned
// campaign read that back as the device's own configured choice.
func TestAReadTokenCannotSwitchADevicesChain(t *testing.T) {
	s, st := newTestServer(t)
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	ctx := context.Background()

	id, err := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x", Driver: "routeros"})
	if err != nil {
		t.Fatal(err)
	}
	readTok := mintToken(t, st, []string{"read"})

	get := func(path string) (int, string) {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+readTok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		buf := make([]byte, 2048)
		n, _ := resp.Body.Read(buf)
		return resp.StatusCode, string(buf[:n])
	}

	// `development` is a perfectly valid chain — the point is who may write it.
	status, body := get(fmt.Sprintf("/api/v1/devices/%d/update-check?channel=development", id))
	if status != http.StatusForbidden {
		t.Errorf("status %d, want 403: a read token switched a router to a non-production chain, "+
			"permanently\n%s", status, body)
	}
	if !strings.Contains(body, "admin") {
		t.Errorf("the refusal should name the scope it needs: %s", body)
	}

	// And a check with no chain stays available to a read token: it is a read.
	// Asserting the exact 503 this engine-less server returns, because "not
	// 403" would also pass if the route were deleted, renamed, or panicking.
	if status, body := get(fmt.Sprintf("/api/v1/devices/%d/update-check", id)); status != http.StatusServiceUnavailable {
		t.Errorf("status %d, want 503 (no engine in this test server): a plain check must reach the "+
			"handler for a read token, which is the whole reason this route is read-scoped\n%s",
			status, body)
	}
}
