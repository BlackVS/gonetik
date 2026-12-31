package webui

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/driver"
	"github.com/BlackVS/gonetik/internal/jobs"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/go-chi/chi/v5"
)

type probeRouter struct{ *dohFixture }

func (s *probeRouter) Dial(context.Context, domain.Device) (driver.Session, error) { return s, nil }
func (s *probeRouter) ProbeDNS(_ context.Context, name string) (string, string) {
	if name == "intranet.test" {
		return "1", "10.1.1.2"
	}
	return "0", ""
}
func (s *probeRouter) Run(ctx context.Context, q string) (string, error) {
	if strings.Contains(q, "dynamic-servers") {
		return "0:false:1:0", nil
	}
	if strings.Contains(q, "cloudflare") {
		return "none", nil
	}
	if strings.Contains(q, "to=hex") {
		return "doh:false:", nil
	}
	return s.dohFixture.Run(ctx, q)
}
func probeHandler(t *testing.T, sessions Sessions) (http.Handler, *sqlite.Store, string) {
	t.Helper()
	return probeWithDialer(t, sessions, &probeRouter{&dohFixture{}})
}
func probeWithDialer(t *testing.T, sessions Sessions, dial jobs.Dialer) (http.Handler, *sqlite.Store, string) {
	t.Helper()
	_, st := testUI(t)
	ctx := context.Background()
	for i := 1; i <= 2; i++ {
		if _, err := st.CreateDevice(ctx, domain.Device{Name: fmt.Sprint("demo", i), Address: fmt.Sprint("router", i)}); err != nil {
			t.Fatal(err)
		}
	}
	dev, err := st.GetDevice(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err = st.PinHostKey(ctx, 1, "test", "pin", "fingerprint"); err != nil {
		t.Fatal(err)
	}
	h := chi.NewRouter()
	h.Mount("/ui", Handler(Config{Store: st, Engine: jobs.New(st, dial, nil, slog.New(slog.DiscardHandler), 1), Sessions: sessions}))
	return h, st, dev.InstanceID
}
func TestDNSProbesSave(t *testing.T) {
	ctx := context.Background()
	h, st, instance := probeHandler(t, fakeSessions{})
	read, _, _ := probeHandler(t, readSessions{})
	const path = "/ui/devices/1/dns-probes"
	post := func(handler http.Handler, path, body string, want int) {
		t.Helper()
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if want == http.StatusSeeOther {
			loc, err := w.Result().Location()
			if err != nil || loc.Query().Get("dns-settings") != "open" || strings.Contains(strings.ToLower(loc.String()), "intranet") {
				t.Fatal("unexpected DNS settings redirect", loc, err)
			}
		}
		if w.Code != want {
			t.Fatalf("got %d want %d %.120s", w.Code, want, w.Body.String())
		}
	}
	form := "csrf=csrf-test&device_instance=" + instance
	good := form + "&domains=Intranet.TEST."
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
	if rec.Code != 405 {
		t.Fatal(rec.Code)
	}
	post(read, path, good, 403)
	post(h, path, "domains=a.b", 403)
	post(h, path, form, 400)
	post(h, path+"?domains=a.b", good, 400)
	post(h, path, good+"&domains=b.a", 400)
	post(h, path, good+"&a=%zz", 400)
	post(h, path, good+"&x="+strings.Repeat("a", 8192), 400)
	post(h, path, good+"%24", 400)
	post(h, "/ui/devices/2/dns-probes", good, 409)
	post(h, "/ui/devices/999/dns-probes", good, 404)
	post(h, path, good, 303)
	if v, err := st.DNSProbes(ctx, 1); err != nil || v != "intranet.test" {
		t.Fatal(v, err)
	}
	if v, err := st.DNSProbes(ctx, 2); err != nil || v != "" {
		t.Fatal(v, err)
	}
	a, err := st.ListAudit(ctx, sqlite.AuditFilter{Action: "dns.probes.saved", Limit: 10})
	if err != nil || len(a) != 1 || strings.Contains(fmt.Sprint(a), "intranet") {
		t.Fatal(a, err)
	}
	multi := good + "%0Ab.test"
	if binaryEdition() == "Pro" || binaryEdition() == "Full" {
		post(h, path, multi, 303)
	} else {
		post(h, path, multi, 400)
		if err := st.SaveDNSProbes(ctx, 1, instance, "test", []string{"intranet.test", "b.test"}); err != nil {
			t.Fatal(err)
		}
	}
	w := retentionSelectRequest(h, "/ui/devices/1/doh-check", url.Values{"csrf": {"csrf-test"}})
	if jobs.DNSProbeLimit == 1 {
		if !strings.Contains(w.Body.String(), "Cannot use saved") || strings.Contains(w.Body.String(), "intranet.test") {
			t.Fatal(w.Body.String())
		}
	} else if !strings.Contains(w.Body.String(), "1 of 2") || !strings.Contains(w.Body.String(), "intranet.test") || !strings.Contains(w.Body.String(), "b.test") {
		t.Fatal(w.Body.String())
	}
	if raw, _ := st.DNSProbes(ctx, 1); raw != "intranet.test\nb.test" {
		t.Fatal(raw)
	}
	post(h, path, form+"&domains=", 303)
	if v, err := st.DNSProbes(ctx, 1); err != nil || v != "" {
		t.Fatal(v, err)
	}
}

func TestForwarderEdition(t *testing.T) {
	h, _, _ := probeHandler(t, fakeSessions{})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/ui/devices/1?tab=dns", nil))
	pro := binaryEdition() == "Pro"
	if strings.Contains(w.Body.String(), `id="dns-probes" open`) || strings.Contains(w.Body.String(), "DNS test domains and forwarders") != pro {
		t.Fatal("unexpected DNS disclosure", binaryEdition())
	}
	if w.Code != 200 || strings.Contains(w.Body.String(), "Compare DNS forwarders") != pro {
		t.Fatal(w.Code, binaryEdition())
	}
	w = retentionSelectRequest(h, "/ui/devices/1/dns-forwarders", url.Values{"csrf": {"csrf-test"}})
	if (w.Code == 400) != pro || !pro && w.Code != 404 {
		t.Fatal(w.Code, binaryEdition())
	}
}

func TestForwardScheduleControls(t *testing.T) {
	ctx := context.Background()
	h, st, instance := probeHandler(t, fakeSessions{})

	d := domain.JobDefinition{Name: "DNS test", Kind: domain.JobDNSForwarders, CronExpr: "0 * * * *", Targets: domain.TargetSelector{Devices: []int64{1}}, Enabled: !jobs.ForwarderSchedules}
	if d.Enabled {
		d.Params = map[string]string{"slot": "1", "approval": strings.Repeat("a", 64)}
	}
	id, err := st.CreateJobDef(ctx, d)
	if err != nil {
		t.Fatal(err)
	}
	want := http.StatusForbidden
	if jobs.ForwarderSchedules {
		want = http.StatusConflict
	}
	path := fmt.Sprintf("/ui/jobs/%d/", id)
	f := url.Values{"csrf": {"csrf-test"}}
	for _, value := range []string{"true", "false"} {
		f.Set("enabled", value)
		w := retentionSelectRequest(h, path+"toggle", f)
		if w.Code != want || jobs.ForwarderSchedules && (!strings.Contains(w.Body.String(), "DNS tab") || w.Header().Get("HX-Retarget") != "#flash") {
			t.Fatal(w.Code, w.Body)
		}
	}
	if !jobs.ForwarderSchedules {
		page := httptest.NewRecorder()
		h.ServeHTTP(page, httptest.NewRequest("GET", "/ui/jobs", nil))
		if page.Code != 200 || !strings.Contains(page.Body.String(), "suspended") || strings.Contains(page.Body.String(), path+"toggle") {
			t.Fatal("expected suspended job")
		}
		f.Del("enabled")
		for _, action := range []string{"run", "delete"} {
			if w := retentionSelectRequest(h, path+action, f); w.Code != 403 {
				t.Fatal(action, w.Code)
			}
		}
		f.Set("device_instance", instance)
		if w := retentionSelectRequest(h, "/ui/devices/1/dns-forwarders/schedule", f); w.Code != 404 {
			t.Fatal(w.Code)
		}
	}
	got, err := st.JobDefByID(ctx, id)
	if err != nil || got.Enabled != d.Enabled || got.Params["approval"] != d.Params["approval"] {
		t.Fatal(got, err)
	}
	if runs, err := st.ListRuns(ctx, 1); err != nil || len(runs) > 0 {
		t.Fatal(runs, err)
	}
}
