package webui

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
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

func TestDNSStatusPills(t *testing.T) {
	_, pages := parseTemplates()
	report := jobs.DoHReport{Advice: "Router DNS answered, but Router Fetch cannot verify the provider certificate.", RepairPreview: true,
		Settings: []jobs.DoHRow{
			{Label: "Global DoH", Detail: "Cloudflare", Status: "Info"},
			{Label: "Verify certificate", Detail: "Disabled", Status: "Warning"},
			{Label: "Gonetik TLS", Detail: "Verified chain", Status: "Passed"},
			{Label: "Router Fetch", Detail: "Missing CA", Status: "Failed"},
		}}
	var out strings.Builder
	if err := pages["device"].ExecuteTemplate(&out, "doh-report", page{Data: report}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`pill-ok">Passed`, `pill-busy">Warning`, `pill-idle">Info`, `pill-bad">Failed`, `<p class="bad">` + report.Advice} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %s in %s", want, out.String())
		}
	}
	if strings.Count(out.String(), `pill-bad">Failed`) != 2 || strings.Contains(out.String(), "Repair DNS") != hasCapability("configuration.changes") {
		t.Fatal(out.String())
	}
}

func TestDNSFlushAccess(t *testing.T) {
	for _, tc := range []struct {
		s    Sessions
		csrf string
		want int
	}{{readSessions{}, "csrf-test", 403}, {fakeSessions{}, "", 403}, {fakeSessions{}, "csrf-test", 403}} {
		h, d := dohHandler(t, tc.s)
		w := retentionSelectRequest(h, "/ui/devices/1/doh-check", url.Values{"flush": {"1"}, "csrf": {tc.csrf}})
		if tc.csrf != "" && hasCapability("configuration.changes") {
			if _, ok := tc.s.(fakeSessions); ok {
				tc.want = 409
			}
		}
		if w.Code != tc.want || d.calls.Load() != 0 {
			t.Fatal(w.Code, d.calls.Load())
		}
	}
}

func TestRouterCertificatesAccess(t *testing.T) {
	paid := hasCapability("configuration.changes")
	for _, tc := range []struct {
		session Sessions
		csrf    string
		want    int
	}{{readSessions{}, "csrf-test", 403}, {fakeSessions{}, "", 403}, {fakeSessions{}, "csrf-test", 502}} {
		h, d := dohHandler(t, tc.session)
		w := retentionSelectRequest(h, "/ui/devices/1/certificates", url.Values{"csrf": {tc.csrf}})
		if !paid {
			tc.want = 404
		}
		if w.Code != tc.want || d.calls.Load() != 0 {
			t.Error("post", w.Code, tc.want)
		}
		w = httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/ui/devices/1?tab=certificates", nil))
		_, admin := tc.session.(fakeSessions)
		if w.Code != 200 || strings.Contains(w.Body.String(), "tabbtn-certificates") != (admin && paid) || d.calls.Load() != 0 {
			t.Error("tab or automatic read", w.Code)
		}
	}
}

func TestDoHProviderPreviewModes(t *testing.T) {
	u := newUI(Config{})
	for _, tc := range []struct {
		kind, hx string
		native   bool
	}{
		{"device-doh-provider", "", true},
		{"device-doh-provider", "false", true},
		{"device-doh-provider", "true", false},
		{"device-doh", "", false},
	} {
		mux := chi.NewRouter()
		mux.Post("/ui/devices/{id}/preview", func(w http.ResponseWriter, r *http.Request) {
			u.confirmed(w, r, tc.kind, "Review", "Check provider")
		})
		r := httptest.NewRequest("POST", "/ui/devices/12/preview", strings.NewReader("selected=private-profile"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("HX-Request", tc.hx)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		body := w.Body.String()
		if strings.Contains(body, "private-profile") || !strings.Contains(body, `name="intent"`) ||
			strings.Contains(body, `href="/ui/devices/12?tab=dns#doh-provider"`) != tc.native ||
			strings.Contains(body, "data-autoshow") == tc.native {
			t.Errorf("unexpected confirmation for %q with HX-Request %q", tc.kind, tc.hx)
		}
	}
}
