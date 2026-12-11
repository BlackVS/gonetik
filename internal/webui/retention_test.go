package webui

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/go-chi/chi/v5"
)

func retentionForm(action, revision string) url.Values {
	return url.Values{"csrf": {"csrf-test"}, "action": {action}, "revision": {revision}, "keep_last": {"1"}, "weekly": {"2"}, "monthly": {"3"}, "yearly": {"1"}, "timezone": {"UTC"}}
}

func retentionRequest(h http.Handler, values url.Values, hx bool) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/ui/admin/retention", strings.NewReader(values.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if hx {
		r.Header.Set("HX-Request", "true")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestRetentionGUI(t *testing.T) {
	h, s := testUI(t)
	ctx := context.Background()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/ui/admin/retention", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "No draft saved") {
		t.Fatalf("initial page: %d %s", w.Code, w.Body.String())
	}
	dev, err := s.CreateDevice(ctx, domain.Device{Name: "fixture", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := s.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: dev, SHA256: "fixture"}, []byte("PRIVATE CONFIG"), []byte{1}); err != nil {
			t.Fatal(err)
		}
	}
	values := retentionForm("preview", "0")
	values.Set("weekly", "0")
	values.Set("monthly", "0")
	values.Set("yearly", "0")
	w = retentionRequest(h, values, true)
	for _, want := range []string{"1 keep", "2 would delete", "Protected: latest text baseline"} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("missing %q", want)
		}
	}
	if w.Code != 200 || w.Header().Get("HX-Retarget") != "#page" || strings.Contains(w.Body.String(), "PRIVATE CONFIG") {
		t.Fatalf("preview response: %d %s", w.Code, w.Body.String())
	}
	if draft, err := s.GetRetentionDraft(ctx); err != nil || draft.Revision != 0 {
		t.Fatalf("preview saved data: %+v %v", draft, err)
	}
	values.Set("action", "save")
	w = retentionRequest(h, values, false)
	if w.Code != 303 {
		t.Fatalf("save: %d %s", w.Code, w.Body.String())
	}
	draft, err := s.GetRetentionDraft(ctx)
	if err != nil || draft.Revision != 1 || draft.UpdatedBy != "web:test" {
		t.Fatalf("saved draft: %+v %v", draft, err)
	}
	w = retentionRequest(h, values, true)
	if w.Code != 409 || w.Header().Get("HX-Retarget") != "#flash" {
		t.Fatalf("conflict: %d %s", w.Code, w.Body.String())
	}
	values.Set("action", "preview")
	values.Set("keep_last", "0")
	w = retentionRequest(h, values, true)
	if !strings.Contains(w.Body.String(), "3 keep") || !strings.Contains(w.Body.String(), "0 would delete") {
		t.Fatal("all-zero policy did not keep all")
	}
	plan, err := s.CreateChangePlan(ctx, domain.ChangePlan{Title: "fixture", Script: "x"}, []int64{dev})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetChangePlanDeviceResult(ctx, plan, dev, domain.ChangeDevApplied, 99999, 0, "", ""); err != nil {
		t.Fatal(err)
	}
	w = retentionRequest(h, values, true)
	if !strings.Contains(w.Body.String(), "Recovery references need attention") || !strings.Contains(w.Body.String(), "Backup is missing") || strings.Contains(w.Body.String(), "id=\"retention-summary\"") {
		t.Fatalf("invalid preview: %s", w.Body.String())
	}
	activation := retentionSelectRequest(h, "/ui/admin/retention/activate", url.Values{"csrf": {"csrf-test"}, "draft_revision": {"1"}, "selection_revision": {"0"}})
	if activation.Code != 409 {
		t.Fatalf("invalid inventory activation: %d", activation.Code)
	}
}

func TestRetentionGUIValidationAndAccess(t *testing.T) {
	h, s := testUI(t)
	for _, field := range []string{"keep_last", "weekly", "monthly", "yearly", "revision", "timezone"} {
		for _, bad := range []string{"", "-1", "garbage", "999999999999999999999999"} {
			v := retentionForm("save", "0")
			v.Set(field, bad)
			if w := retentionRequest(h, v, true); w.Code != 400 {
				t.Errorf("%s=%q: %d", field, bad, w.Code)
			}
		}
	}
	v := retentionForm("save", "0")
	v.Del("csrf")
	if w := retentionRequest(h, v, false); w.Code != 403 {
		t.Fatalf("CSRF: %d", w.Code)
	}
	root := chi.NewRouter()
	root.Mount("/ui", Handler(Config{Store: s, Sessions: readSessions{}}))
	for _, action := range []string{"save", "preview"} {
		if w := retentionRequest(root, retentionForm(action, "0"), false); w.Code != 403 {
			t.Fatalf("read-only %s: %d", action, w.Code)
		}
	}
	w := httptest.NewRecorder()
	root.ServeHTTP(w, httptest.NewRequest("GET", "/ui/admin/retention", nil))
	if w.Code != 403 {
		t.Fatalf("read-only page: %d", w.Code)
	}
	if d, err := s.GetRetentionDraft(context.Background()); err != nil || d.Revision != 0 {
		t.Fatalf("rejected writes persisted: %+v %v", d, err)
	}
}

func TestRetentionGUIRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	open := func() (*sqlite.Store, http.Handler) {
		t.Helper()
		s, err := sqlite.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		root := chi.NewRouter()
		root.Mount("/ui", Handler(Config{Store: s, Sessions: fakeSessions{}}))
		return s, root
	}
	s, h := open()
	if w := retentionRequest(h, retentionForm("save", "0"), false); w.Code != 303 {
		t.Fatal(w.Code)
	}
	stage := retentionSelectRequest(h, "/ui/admin/retention/activate", url.Values{"csrf": {"csrf-test"}, "draft_revision": {"1"}, "selection_revision": {"0"}})
	token := retentionIntent(t, stage)
	confirmed := retentionSelectRequest(h, "/ui/admin/retention/activate", url.Values{"csrf": {"csrf-test"}, "intent": {token}, "confirm_text": {"calendar retention"}})
	if confirmed.Code != 303 && confirmed.Header().Get("HX-Redirect") == "" {
		t.Fatal(confirmed.Code)
	}
	s.Close()
	s, h = open()
	defer s.Close()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/ui/admin/retention", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Active policy: calendar") || !strings.Contains(w.Body.String(), "Editing draft revision 1") || !strings.Contains(w.Body.String(), `name="monthly" min="0" step="1" value="3"`) {
		t.Fatalf("restart page: %d %s", w.Code, w.Body.String())
	}
}

func TestRetentionPreviewRepresentativeInventory(t *testing.T) {
	h, s := testUI(t)
	ctx := context.Background()
	for d := 0; d < 6; d++ {
		dev, err := s.CreateDevice(ctx, domain.Device{Name: strconv.Itoa(d), Address: "x"})
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 208; i++ {
			if _, err := s.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: dev, Sensitive: i%2 == 0, SHA256: "fixture"}, []byte{1}, []byte{2}); err != nil {
				t.Fatal(err)
			}
		}
	}
	start := time.Now()
	w := retentionRequest(h, retentionForm("preview", "0"), true)
	t.Logf("Preview and HTML for 1,248 snapshots across six devices: %s", time.Since(start))
	if w.Code != 200 || strings.Count(w.Body.String(), `<span class="pill `) != 1248 {
		t.Fatalf("incomplete preview: status %d", w.Code)
	}
}
