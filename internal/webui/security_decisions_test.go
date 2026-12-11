package webui

import (
	"context"
	"log/slog"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/jobs"
	"github.com/go-chi/chi/v5"
)

func TestSecurityDecisionWorkflow(t *testing.T) {
	h, st := testUI(t)
	seedSecurityPresentation(t, st)
	ctx := context.Background()
	e := jobs.New(st, nil, nil, slog.New(slog.DiscardHandler), 1)
	report, err := e.DeviceSecurity(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	var token string
	for _, f := range report.Findings {
		if f.Record.ID == "CVE-2026-67279" {
			token = f.DecisionToken
		}
	}
	if token == "" {
		t.Fatal("missing uncertain decision token")
	}
	path := "/ui/security/devices/1/decisions"
	form := url.Values{"csrf": {"csrf-test"}, "cve": {"CVE-2026-67279"}, "token": {token}, "verdict": {"not_applicable"}, "rationale": {"Reviewed <script>unsafe()</script> conditions"}, "page": {"2"}}
	if w := postAction(h, path, url.Values{}); w.Code != 403 {
		t.Fatal("missing CSRF accepted", w.Code)
	}
	reader := chi.NewRouter()
	reader.Mount("/ui", Handler(Config{Store: st, Engine: e, Sessions: readSessions{}, Logger: slog.New(slog.DiscardHandler)}))
	if w := postAction(reader, path, form); w.Code != 403 {
		t.Fatal("reader wrote decision", w.Code)
	}
	initial := postAction(h, path, form)
	if _, n, _ := st.SecurityDecisionHistory(ctx, 1, 25, 0); n != 0 {
		t.Fatal("unconfirmed mutation")
	}
	saved := confirmAction(t, h, path, initial)
	if saved.Code != 303 || !strings.Contains(saved.Header().Get("Location"), "page=2") {
		t.Fatal(saved.Code, saved.Body.String(), saved.Header())
	}
	if w := confirmAction(t, h, path, initial); w.Code != 400 {
		t.Fatal("intent replay accepted", w.Code)
	}
	updated, err := e.DeviceSecurity(ctx, 1)
	if err != nil || updated.ManualNotApplicable != 1 || updated.Affected != report.Affected || updated.Unassessed != report.Unassessed {
		t.Fatal("automatic verdict changed", updated, err)
	}
	for _, p := range []string{"/ui/security/devices/1", path, "/ui/security"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", p, nil))
		if w.Code != 200 || !utf8.Valid(w.Body.Bytes()) || strings.Contains(w.Body.String(), "<script>unsafe()") {
			t.Fatal("unsafe result", p, w.Code)
		}
		if !strings.Contains(w.Body.String(), "not applicable") && !strings.Contains(w.Body.String(), "Not applicable") {
			t.Fatal("manual decision missing", p)
		}
	}
	history, _, err := st.SecurityDecisionHistory(ctx, 1, 25, 0)
	if err != nil {
		t.Fatal(err)
	}
	proof := httptest.NewRecorder()
	h.ServeHTTP(proof, httptest.NewRequest("GET", path+"/"+strconv.FormatInt(history[0].ID, 10)+"/evidence", nil))
	if proof.Code != 200 || !strings.Contains(proof.Body.String(), "CVE-2026-67279") || proof.Header().Get("Content-Type") != "application/json" {
		t.Fatal("missing reviewed evidence")
	}
	// A confirmation opened before an inventory update must refuse rather than
	// bind the decision to a newly observed version.
	report, _ = e.DeviceSecurity(ctx, 1)
	for _, f := range report.Findings {
		if f.Record.ID == "CVE-2026-67279" {
			form.Set("token", f.DecisionToken)
		}
	}
	staged := postAction(h, path, form)
	if err = st.UpdateDeviceFacts(ctx, 1, domain.Device{OSVersion: "7.25.2"}); err != nil {
		t.Fatal(err)
	}
	if w := confirmAction(t, h, path, staged); w.Code != 409 {
		t.Fatal("stale confirmation accepted", w.Code, w.Body.String())
	}
	history, _, _ = st.SecurityDecisionHistory(ctx, 1, 25, 0)
	if history[0].EndedAt != "" {
		t.Fatal("router update expired shared rule")
	}
}
