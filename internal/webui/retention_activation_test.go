package webui

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/retention"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/go-chi/chi/v5"
)

func retentionSelectRequest(h http.Handler, path string, v url.Values) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", path, strings.NewReader(v.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("HX-Request", "true")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func retentionIntent(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	_, rest, ok := strings.Cut(w.Body.String(), `name="intent" value="`)
	if !ok {
		t.Fatalf("no intent: %d %s", w.Code, w.Body.String())
	}
	token, _, _ := strings.Cut(rest, `"`)
	return token
}
func TestRetentionActivationGUI(t *testing.T) {
	h, s := testUI(t)
	ctx := context.Background()
	p := retention.Policy{KeepLast: 4, Weekly: 2, Timezone: "UTC"}
	if _, err := s.SaveRetentionDraft(ctx, p, 0, "operator"); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"csrf": {"csrf-test"}, "draft_revision": {"1"}, "selection_revision": {"0"}}
	stage := retentionSelectRequest(h, "/ui/admin/retention/activate", form)
	for _, text := range []string{"last 4, weekly 2", "0 keep, 0 would delete", "Upgrade every instance", "calendar retention"} {
		if !strings.Contains(stage.Body.String(), text) {
			t.Errorf("missing %q", text)
		}
	}
	token := retentionIntent(t, stage)
	if r, err := s.GetRetentionSelection(ctx); err != nil || r.Revision != 0 {
		t.Fatalf("staging selected: %+v %v", r, err)
	}
	confirm := url.Values{"csrf": {"csrf-test"}, "intent": {token}, "confirm_text": {"calendar retention"}}
	w := retentionSelectRequest(h, "/ui/admin/retention/activate", confirm)
	if w.Code != 303 && w.Header().Get("HX-Redirect") == "" {
		t.Fatalf("confirm %d %s", w.Code, w.Body.String())
	}
	r, err := s.GetRetentionSelection(ctx)
	if err != nil || r.Policy != p || r.Mode != "calendar" || r.UpdatedBy != "web:test" {
		t.Fatalf("selected: %+v %v", r, err)
	}
	if w := retentionSelectRequest(h, "/ui/admin/retention/activate", confirm); w.Code != 400 {
		t.Fatalf("replay: %d", w.Code)
	}
	// A later saved draft must leave active values and GUI source intact.
	if _, err := s.SaveRetentionDraft(ctx, retention.Policy{KeepLast: 1, Timezone: "UTC"}, 1, "editor"); err != nil {
		t.Fatal(err)
	}
	page := httptest.NewRecorder()
	h.ServeHTTP(page, httptest.NewRequest("GET", "/ui/admin/retention", nil))
	for _, text := range []string{"Active policy: calendar", "4 / 2 / 0 / 0", "draft revision 1", "Legacy configuration (inactive)"} {
		if !strings.Contains(page.Body.String(), text) {
			t.Errorf("missing active %q", text)
		}
	}
	stage = retentionSelectRequest(h, "/ui/admin/retention/legacy", url.Values{"csrf": {"csrf-test"}, "selection_revision": {"1"}})
	token = retentionIntent(t, stage)
	confirm = url.Values{"csrf": {"csrf-test"}, "intent": {token}, "confirm_text": {"legacy retention"}}
	w = retentionSelectRequest(h, "/ui/admin/retention/legacy", confirm)
	if w.Code != 303 && w.Header().Get("HX-Redirect") == "" {
		t.Fatalf("legacy %d %s", w.Code, w.Body.String())
	}
	r, err = s.GetRetentionSelection(ctx)
	if err != nil || r.Mode != "legacy" || r.Revision != 2 {
		t.Fatalf("legacy %+v %v", r, err)
	}
	entries, err := s.ListAudit(ctx, sqlite.AuditFilter{Action: "retention.selected"})
	if err != nil || len(entries) != 2 {
		t.Fatalf("audit %d %v", len(entries), err)
	}
}

func TestRetentionActivationConflictsAndBinding(t *testing.T) {
	for _, fault := range []string{"draft_change", "selection_change", "future_revision", "path", "missing_csrf", "read_only", "wrong_phrase"} {
		t.Run(fault, func(t *testing.T) {
			h, s := testUI(t)
			ctx := context.Background()
			p := retention.Policy{KeepLast: 4, Timezone: "UTC"}
			if _, err := s.SaveRetentionDraft(ctx, p, 0, "operator"); err != nil {
				t.Fatal(err)
			}
			form := url.Values{"csrf": {"csrf-test"}, "draft_revision": {"1"}, "selection_revision": {"0"}}
			if fault == "future_revision" {
				form.Set("draft_revision", "2")
			}
			stage := retentionSelectRequest(h, "/ui/admin/retention/activate", form)
			token := retentionIntent(t, stage)
			if fault == "draft_change" || fault == "future_revision" {
				if _, err := s.SaveRetentionDraft(ctx, retention.Policy{Timezone: "UTC"}, 1, "editor"); err != nil {
					t.Fatal(err)
				}
			}
			if fault == "selection_change" {
				if _, err := s.SelectLegacyRetention(ctx, 0, "editor"); err != nil {
					t.Fatal(err)
				}
			}
			target := "/ui/admin/retention/activate"
			want := 409
			if fault == "path" {
				target = "/ui/admin/retention/legacy"
				want = 400
			}
			confirm := url.Values{"csrf": {"csrf-test"}, "intent": {token}, "confirm_text": {"calendar retention"}}
			if fault == "missing_csrf" {
				confirm.Del("csrf")
				want = 403
			}
			if fault == "read_only" {
				root := chi.NewRouter()
				root.Mount("/ui", Handler(Config{Store: s, Sessions: readSessions{}}))
				h = root
				want = 403
			}
			if fault == "wrong_phrase" {
				confirm.Set("confirm_text", "wrong")
				want = 200
			}
			w := retentionSelectRequest(h, target, confirm)
			if w.Code != want {
				t.Fatalf("got %d want %d: %s", w.Code, want, w.Body.String())
			}
			r, err := s.GetRetentionSelection(ctx)
			if err != nil || r.Mode != "legacy" {
				t.Fatalf("mutated %+v %v", r, err)
			}
		})
	}
}
