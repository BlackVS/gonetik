package webui

import (
	"context"
	"github.com/BlackVS/gonetik/internal/jobs"
	"github.com/BlackVS/gonetik/internal/securityfeed"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/go-chi/chi/v5"
	"log/slog"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestSecurityKEVPendingAndManualEligibility(t *testing.T) {
	at := time.Now().UTC()
	row := sqlite.SecurityFeedState{Source: "cisa-kev", Snapshot: []byte(`{}`), AttemptedAt: at.Format(time.RFC3339Nano), AttemptedParser: 0, ParsedParser: 0, LastError: "Failed"}
	v := securitySourceView(row)
	if v.NextManual != at.Add(time.Minute).Format(time.RFC3339) || !strings.Contains(v.LastError, securityfeed.ApplicabilityRefreshNotice) {
		t.Fatalf("bad legacy view: %+v", v)
	}
	row.AttemptedParser = 1
	v = securitySourceView(row)
	if !strings.Contains(v.LastError, securityfeed.ApplicabilityRefreshNotice) {
		t.Fatal("failed attempt hid pending parse")
	}
	row.ParsedParser = 1
	row.LastError = ""
	if v = securitySourceView(row); v.LastError != "" {
		t.Fatal("successful parse still pending")
	}
}

func TestSecurityRefreshRequiresAdmin(t *testing.T) {
	_, st := testUI(t)
	h := chi.NewRouter()
	h.Mount("/ui", Handler(Config{Store: st, Engine: jobs.New(st, nil, nil, slog.New(slog.DiscardHandler), 1), Sessions: readSessions{}, Logger: slog.New(slog.DiscardHandler)}))
	w := postAction(h, "/ui/security/refresh", url.Values{"csrf": {"csrf-test"}})
	if w.Code != 403 {
		t.Fatal("reader admitted", w.Code)
	}
	run, err := st.LatestSecurityRefresh(context.Background())
	if err != nil || run != nil {
		t.Fatal("reader queued work", err)
	}
}

func TestSecurityRefreshConfirmationAndReceipt(t *testing.T) {
	h, st := testUI(t)
	path := "/ui/security/refresh"
	if w := postAction(h, path, url.Values{}); w.Code != 403 {
		t.Fatal("missing CSRF accepted")
	}
	w := postAction(h, path, url.Values{"csrf": {"csrf-test"}, "filter": {"recheck"}})
	if !strings.Contains(w.Body.String(), "No router is contacted") {
		t.Fatal(w.Body.String())
	}
	run, err := st.LatestSecurityRefresh(context.Background())
	if err != nil || run != nil {
		t.Fatal("unconfirmed request queued work")
	}
	confirmed := confirmAction(t, h, path, w)
	if confirmed.Code != 303 {
		t.Fatalf("confirm %d %s", confirmed.Code, confirmed.Body.String())
	}
	target, err := url.Parse(confirmed.Header().Get("Location"))
	if err != nil || target.Path != "/ui/security" || target.Query().Get("filter") != "recheck" || target.Query().Get("flash") == "" || target.Fragment != "public-sources" {
		t.Fatal("refresh lost the current filter", confirmed.Header())
	}
	run, err = st.LatestSecurityRefresh(context.Background())
	if err != nil || run == nil || run.DeviceID != 0 {
		t.Fatal("missing fleet-scoped run")
	}
	if replay := confirmAction(t, h, path, w); replay.Code != 400 {
		t.Fatal("intent replay accepted")
	}
	get := httptest.NewRecorder()
	h.ServeHTTP(get, httptest.NewRequest("GET", "/ui/security", nil))
	if !strings.Contains(get.Body.String(), "Latest manual source refresh") || !strings.Contains(get.Body.String(), "Next routine / manual attempt") {
		t.Fatal("missing source receipt controls")
	}
}
