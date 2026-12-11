package webui

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/snapshot"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/go-chi/chi/v5"
)

// Six anonymous synthetic devices exercise the migration inventory's coverage
// states without embedding its private names/addresses or dialing any router.
func backupCoverageUI(t *testing.T) (http.Handler, *sql.DB) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "coverage.db")
	st, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	ctx := context.Background()
	recent := time.Now().UTC().Add(-72 * time.Hour).Truncate(time.Minute)
	cron := fmt.Sprintf("CRON_TZ=UTC %d %d * * %d", recent.Minute(), recent.Hour(), recent.Weekday())
	for i, name := range []string{"No backup", "Unscheduled", "Weekly current", "Overdue", "Latest failed", "Mixed backups"} {
		id, err := st.CreateDevice(ctx, domain.Device{Name: name, Address: "127.0.0.1"})
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			continue
		}
		checked := recent
		if i == 3 {
			checked = recent.AddDate(0, 0, -7)
		}
		body := snapshot.Compress("/system identity\nset name=fixture\n")
		sid, err := st.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: id, SHA256: "fixture"}, body, body)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`UPDATE config_snapshots SET taken_at = '2026-01-01T00:00:00Z', checked_at = ? WHERE id = ?`, checked.Format(time.RFC3339), sid); err != nil {
			t.Fatal(err)
		}
		def, err := st.CreateJobDef(ctx, domain.JobDefinition{Name: fmt.Sprintf("weekly-%d", id), Kind: domain.JobConfigBackup, Enabled: i != 1, CronExpr: cron, Targets: domain.TargetSelector{Devices: []int64{id}}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`INSERT INTO job_runs (device_id, definition_id, kind, state, queued_at, started_at, finished_at) VALUES (?, ?, 'config_backup', 'succeeded', ?, ?, ?)`, id, def, checked.Add(-time.Minute).Format(time.RFC3339), checked.Add(-time.Minute).Format(time.RFC3339), checked.Format(time.RFC3339)); err != nil {
			t.Fatal(err)
		}
		if i == 4 {
			if _, err := db.Exec(`INSERT INTO job_runs (device_id, definition_id, kind, state, queued_at, started_at, finished_at) VALUES (?, ?, 'config_backup', 'failed', ?, ?, ?)`, id, def, recent.Format(time.RFC3339), recent.Format(time.RFC3339), time.Now().UTC().Format(time.RFC3339)); err != nil {
				t.Fatal(err)
			}
		}
		if i == 5 {
			if _, err := st.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: id, Sensitive: true, SHA256: "sensitive"}, body, body); err != nil {
				t.Fatal(err)
			}
			if _, err := st.InsertBinaryBackup(ctx, domain.BinaryBackup{DeviceID: id, BlobID: "fixture", SizeBytes: 123}, "", nil); err != nil {
				t.Fatal(err)
			}
			if _, err := st.CreateJobDef(ctx, domain.JobDefinition{Name: "sensitive-weekly", Kind: domain.JobConfigBackup, Enabled: true, CronExpr: cron, Targets: domain.TargetSelector{Devices: []int64{id}}, Params: map[string]string{"sensitive": "true"}}); err != nil {
				t.Fatal(err)
			}
		}
	}
	root := chi.NewRouter()
	root.Mount("/ui", Handler(Config{Store: st, Sessions: fakeSessions{}, Logger: slog.New(slog.DiscardHandler)}))
	return root, db
}

func TestBackupCoverageRenderAndRefresh(t *testing.T) {
	h, db := backupCoverageUI(t)
	for _, path := range []string{"/ui/", "/ui/backup-coverage-fragment"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
		body := w.Body.String()
		if strings.Count(body, `data-coverage-device=`) != 6 {
			t.Fatalf("missing devices: %s", body)
		}
		for _, label := range []string{"No backup", "No effective schedule", "Current", "Overdue", "Latest result unsuccessful", "No scheduled success", "Sensitive export", "Binary #", "Captured", "Checked", "/ui/jobs#job-"} {
			if !strings.Contains(body, label) {
				t.Errorf("%s missing %q", path, label)
			}
		}
		if path != "/ui/" && strings.Contains(body, "<!DOCTYPE") {
			t.Fatal("fragment contains a full page")
		}
	}
	if _, err := db.Exec(`UPDATE job_definitions SET enabled = 0`); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/ui/backup-coverage-fragment", nil))
	if strings.Count(w.Body.String(), "No effective schedule") != 6 {
		t.Fatal("refresh retained stale schedule coverage")
	}
}

func TestBackupCoverageOldRunLink(t *testing.T) {
	h, db := backupCoverageUI(t)
	for i := 0; i < 65; i++ {
		if _, err := db.Exec(`INSERT INTO job_runs (kind, state, queued_at) VALUES ('facts', 'queued', '2026-10-28T00:00:00Z')`); err != nil {
			t.Fatal(err)
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/ui/jobs?run=5", nil))
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/ui/jobs?page=3#run-5" {
		t.Fatalf("wrong history page: %d %s", w.Code, w.Header().Get("Location"))
	}
	for _, tc := range []struct {
		query string
		code  int
	}{{"bad", 400}, {"-1", 400}, {"9999", 404}} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/ui/jobs?run="+tc.query, nil))
		if w.Code != tc.code {
			t.Fatalf("run %s: %d", tc.query, w.Code)
		}
	}
}
