package webui

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/driver"
	"github.com/BlackVS/gonetik/internal/jobs"
	"github.com/go-chi/chi/v5"
)

type dohFixture struct {
	driver.Session
	calls atomic.Int32
}

func (s *dohFixture) Dial(context.Context, domain.Device) (driver.Session, error) {
	s.calls.Add(1)
	return s, nil
}
func (s *dohFixture) Close() error { return nil }
func (s *dohFixture) Run(_ context.Context, q string) (string, error) {
	if s.calls.Load() > 1 {
		return "", fmt.Errorf("private failure")
	}
	switch {
	case strings.Contains(q, "dynamic-servers"):
		return "32:false:1:0", nil
	case strings.Contains(q, "cloudflare"):
		return "cloudflare", nil
	case strings.Contains(q, "forwarders"):
		return "1\n2:true", nil
	case strings.Contains(q, "timestamp"):
		return fmt.Sprint(time.Now().UnixNano()), nil
	case strings.Contains(q, "builtin-trust-store"):
		return "dns", nil
	}
	return "1", nil
}

func dohHandler(t *testing.T, sessions Sessions) (http.Handler, *dohFixture) {
	_, st := testUI(t)
	if _, err := st.CreateDevice(context.Background(), domain.Device{Name: "demo", Address: "unused"}); err != nil {
		t.Fatal(err)
	}
	d := &dohFixture{}
	h := chi.NewRouter()
	h.Mount("/ui", Handler(Config{Store: st, Engine: jobs.New(st, d, nil, slog.New(slog.DiscardHandler), 1), Sessions: sessions}))
	return h, d
}

func TestDeviceDoHAccess(t *testing.T) {
	for _, tc := range []struct {
		sessions           Sessions
		method, path, csrf string
		want               int
	}{
		{readSessions{}, "POST", "1", "csrf-test", 403},
		{fakeSessions{}, "POST", "1", "", 403},
		{fakeSessions{}, "GET", "1", "csrf-test", 405},
		{fakeSessions{}, "POST", "999", "csrf-test", 404},
		{fakeSessions{}, "POST", "1", "csrf-test", 200},
	} {
		h, d := dohHandler(t, tc.sessions)
		r := httptest.NewRequest(tc.method, "/ui/devices/"+tc.path+"/doh-check", nil)
		r.Header.Set("X-CSRF-Token", tc.csrf)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.want || (d.calls.Load() > 0) != (tc.want == 200) {
			t.Errorf("got %d want %d, calls %d", w.Code, tc.want, d.calls.Load())
		}
		if tc.want == 200 && !strings.Contains(w.Body.String(), "Cloudflare") {
			t.Error("result missing")
		}
	}
}

func TestDoHChainAndRepairAccess(t *testing.T) {
	for _, action := range []string{"doh-chain", "doh-repair", "doh-provider"} {
		for _, tc := range []struct {
			s    Sessions
			csrf string
			want int
		}{
			{readSessions{}, "csrf-test", 403}, {fakeSessions{}, "", 403}, {fakeSessions{}, "csrf-test", 502},
		} {
			h, d := dohHandler(t, tc.s)
			r := httptest.NewRequest("POST", "/ui/devices/1/"+action, nil)
			r.Header.Set("X-CSRF-Token", tc.csrf)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			want := tc.want
			if action == "doh-repair" && want == 502 {
				want = 403
				if hasCapability("configuration.changes") {
					want = 409
				}
			}
			if action == "doh-provider" && want == 502 {
				want = 403
				if hasCapability("configuration.changes") {
					want = 400
				}
			}
			if w.Code != want || d.calls.Load() != 0 {
				t.Errorf("%s got %v want %v calls %d", action, w.Code, want, d.calls.Load())
			}
		}
	}
}
