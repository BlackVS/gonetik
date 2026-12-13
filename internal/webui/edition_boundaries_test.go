package webui

import (
	"bytes"
	"context"
	"fmt"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/edition"
	"github.com/BlackVS/gonetik/internal/jobs"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/go-chi/chi/v5"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstalledBinaryLabel(t *testing.T) {
	h, _ := testUI(t)
	label := "Gonetik " + map[string]string{"community": "Community", "home": "Home", "pro": "Pro", "full": "Full"}[edition.Current().Name] + " test"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/ui/admin?tab=instance", nil))
	for _, want := range []string{`class="footer-meta">` + label + `</div>`, "Installed version: <strong>" + label + "</strong>"} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("HTTP %d: missing %q", w.Code, want)
		}
	}
}

func TestEditionAssetsAndUnavailableRoutes(t *testing.T) {
	h, _ := testUI(t)
	for _, tc := range []struct{ cap, path, marker, page string }{
		{"auth.passkey", "/ui/account/passkeys/begin", "navigator.credentials", ""},
		{"notify.email", "/ui/admin/notifications", "notification-settings", ""},
		{"storage.s3", "/ui/admin/s3", "s3-settings", "s3"},
		{"configuration.changes", "/ui/changes", "", "changes"},
		{"reports.schedule", "/ui/jobs/report", "copy-settings", "copy-editor"},
	} {
		t.Run(tc.cap, func(t *testing.T) {
			js, err := assets.ReadFile("static/app.js")
			if err != nil {
				t.Fatal(err)
			}
			available := hasCapability(tc.cap)
			if tc.marker != "" && bytes.Contains(js, []byte(tc.marker)) != available {
				t.Fatalf("script inclusion mismatch for %s", tc.cap)
			}
			if tc.page != "" {
				_, pages := parseTemplates()
				if (pages[tc.page] != nil) != available {
					t.Fatalf("page inclusion mismatch: %s", tc.page)
				}
			}
			if available {
				return
			}
			req := httptest.NewRequest("POST", tc.path, strings.NewReader("csrf=csrf-test"))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != http.StatusForbidden || w.Header().Get("X-Gonetik-Error") != "capability_unavailable" || strings.Contains(w.Body.String(), `name="intent"`) {
				t.Fatalf("unavailable route: %d %s", w.Code, w.Body.String())
			}
		})
	}
	// The asset served to browsers must be exactly the fingerprinted composition.
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/ui/static/app.js", nil))
	expected, _ := assets.ReadFile("static/app.js")
	if w.Code != 200 || !bytes.Equal(w.Body.Bytes(), expected) {
		t.Fatal("served script differs from composed asset")
	}
}

func TestUnavailableReportPreservesDefinition(t *testing.T) {
	if hasCapability("reports.schedule") {
		t.Skip("report module is included")
	}
	h, st := testUI(t)
	ctx := context.Background()
	id, err := st.CreateJobDef(ctx, domain.JobDefinition{Name: "Retained report", Kind: domain.JobReport, CronExpr: "CRON_TZ=UTC 0 5 * * 1", Enabled: true, Params: map[string]string{"sections": "backups", "recipients": "operator@example.test"}})
	if err != nil {
		t.Fatal(err)
	}
	before, err := st.JobDefByID(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"edit", "run", "toggle", "delete"} {
		req := httptest.NewRequest("POST", fmt.Sprintf("/ui/jobs/%d/%s", id, action), strings.NewReader("csrf=csrf-test&enabled=true"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != 403 || strings.Contains(w.Body.String(), `name="intent"`) {
			t.Fatalf("%s: %d %s", action, w.Code, w.Body.String())
		}
	}
	after, err := st.JobDefByID(ctx, id)
	if err != nil || sqlite.JobDefinitionVersion(before) != sqlite.JobDefinitionVersion(after) {
		t.Fatalf("retained definition changed: %v", err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/ui/jobs", nil))
	if !strings.Contains(w.Body.String(), "Suspended — module unavailable") {
		t.Fatal("saved report not shown as suspended")
	}
}

func TestEditionReportsUnknownSettingsWithoutDisclosingThem(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	box, err := secret.New(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := box.Seal([]byte(`{"future_private_option":{"credential":"hidden-future-secret"}}`), secret.NotificationSettingsAAD())
	if err != nil {
		t.Fatal(err)
	}
	if err = st.SaveNotificationSettings(ctx, 0, sealed, "fixture"); err != nil {
		t.Fatal(err)
	}
	engine := jobs.New(st, nil, nil, slog.New(slog.DiscardHandler), 1)
	engine.Box = box
	edition.Current().Configure(engine)
	h := chi.NewRouter()
	h.Mount("/ui", Handler(Config{Store: st, Engine: engine, Sessions: fakeSessions{}, Logger: slog.New(slog.DiscardHandler)}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/ui/admin?tab=notifications", nil))
	body := w.Body.String()
	if w.Code != 200 || !strings.Contains(body, "fields this version does not understand") || strings.Contains(body, "hidden-future-secret") || strings.Contains(body, "future_private_option") {
		t.Fatalf("unknown settings disclosure or missing warning: %d %s", w.Code, body)
	}
	_, after, err := st.NotificationSettings(ctx)
	if err != nil || !bytes.Equal(sealed, after) {
		t.Fatal("inspection changed preserved settings", err)
	}
}
