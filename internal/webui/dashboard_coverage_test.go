package webui

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/go-chi/chi/v5"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCoverageReaderDoesNotExposeExternalStorage(t *testing.T) {
	_, st := userUI(t, time.Now())
	ctx := context.Background()
	if _, err := st.SaveS3Destination(ctx, 0, 0, "private-destination", "fixture", func(int64) ([]byte, error) { return []byte("unreadable"), nil }); err != nil {
		t.Fatal(err)
	}
	root := chi.NewRouter()
	root.Mount("/ui", Handler(Config{Store: st, Sessions: readSessions{}}))
	for _, path := range []string{"/ui/?coverage=failed", "/ui/backup-coverage-fragment?coverage=failed"} {
		w := httptest.NewRecorder()
		root.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal(w.Code, w.Body.String())
		}
		for _, private := range []string{"private-destination", "External storage health", "copy coverage filters", "External-copy filter:"} {
			if strings.Contains(w.Body.String(), private) {
				t.Fatalf("reader received %q", private)
			}
		}
	}
}

func seedDashboardCopies(t *testing.T, db *sql.DB) {
	t.Helper()
	_, err := db.Exec(`INSERT INTO s3_destinations(id,name,revision,sealed) VALUES(1,'Synthetic storage',1,x'00')`)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC()
	inspection, _ := json.Marshal(map[string]any{"complete": true, "capacity": "ok", "finished_at": at})
	_, err = db.Exec(`INSERT INTO s3_monitoring(destination_id,enabled,next_at,latest) VALUES(1,1,?,?)`, at.Add(time.Hour).Unix(), inspection)
	if err != nil {
		t.Fatal(err)
	}
	def := domain.JobDefinition{ID: 100, Name: "Synthetic external copy", Kind: domain.JobExternalCopy, Enabled: true, CronExpr: "CRON_TZ=UTC 0 5 * * 0", Targets: domain.TargetSelector{Devices: []int64{3}}, Params: map[string]string{"destination_id": "1", "kinds": "sensitive,binary"}}
	targets, _ := json.Marshal(def.Targets)
	params, _ := json.Marshal(def.Params)
	_, err = db.Exec(`INSERT INTO job_definitions(id,name,kind,cron_expr,target_selector,params,enabled) VALUES(100,?,?,?,?,?,1)`, def.Name, def.Kind, def.CronExpr, string(targets), string(params))
	if err != nil {
		t.Fatal(err)
	}
	var instance string
	if err := db.QueryRow(`SELECT instance_id FROM devices WHERE id=3`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	intent, _ := json.Marshal(map[string]any{"scheduled": true, "definition_version": sqlite.JobDefinitionVersion(def), "kinds": []string{"sensitive", "binary"}, "device": map[string]any{"instance_id": instance}})
	receipt, _ := json.Marshal(map[string]any{"verified_at": at, "retain_until": at.Add(7 * 24 * time.Hour)})
	_, err = db.Exec(`INSERT INTO job_runs(id,device_id,definition_id,kind,state,queued_at,finished_at) VALUES(100,3,100,'external_copy','succeeded',?,?)`, at.Format(time.RFC3339), at.Format(time.RFC3339))
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`INSERT INTO external_copies(run_id,device_id,definition_id,destination_id,operation_id,intent,phase,transfer_receipt,closed) VALUES(100,3,100,1,'synthetic',?,'verified',?,1)`, string(intent), string(receipt))
	if err != nil {
		t.Fatal(err)
	}
}

func TestDashboardCopyAndStorageEvidence(t *testing.T) {
	h, db := backupCoverageUI(t)
	seedDashboardCopies(t, db)
	get := func(query string) string {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/ui/"+query, nil))
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	body := get("")
	wants := []string{"Synthetic external copy", "Included: sensitive, binary", "Verified COMPLIANCE until", "Inspection complete"}
	if hasCapability("storage.s3") {
		wants = append(wants, "Monitoring enabled", "/ui/external-copies/runs/100", "5 missing copy coverage")
	} else {
		wants = append(wants, "Suspended", "historical result:")
		for _, forbidden := range []string{"Monitoring enabled", "/ui/external-copies/runs/100", "5 missing copy coverage"} {
			if strings.Contains(body, forbidden) {
				t.Fatalf("unavailable storage is active: %s", forbidden)
			}
		}
	}
	for _, want := range wants {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
	if _, err := db.ExecContext(context.Background(), `UPDATE job_runs SET state='failed' WHERE id=100`); err != nil {
		t.Fatal(err)
	}
	body = get("?coverage=failed")
	if strings.Count(body, "data-coverage-device=") != 1 || !strings.Contains(body, `data-coverage-device="3"`) {
		t.Fatal(body)
	}
	failure, _ := json.Marshal(map[string]any{"complete": false, "failure": "access", "finished_at": time.Now().UTC()})
	if _, err := db.Exec(`UPDATE s3_monitoring SET latest=?`, failure); err != nil {
		t.Fatal(err)
	}
	body = get("")
	if !strings.Contains(body, "Inspection failed") || !strings.Contains(body, "Last verified copy:") {
		t.Fatal("storage failure must not erase historical copy evidence")
	}
}

func TestCoveragePaginationAndSearch(t *testing.T) {
	h, db := backupCoverageUI(t)
	for i := 0; i < 60; i++ {
		if _, err := db.Exec(`INSERT INTO devices(name,address,driver,created_at,updated_at) VALUES(?,?,'routeros','2026-11-25T00:00:00Z','2026-11-25T00:00:00Z')`, fmt.Sprintf("fleet-%03d", i), "192.0.2.1"); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		query    string
		count    int
		contains string
	}{
		{"", 25, "fleet-000"}, {"?page=2", 25, "fleet-019"}, {"?page=999999999999999999999999", 25, "fleet-000"}, {"?q=fleet-05", 10, "fleet-059"}, {"?coverage=missing", 25, "External-copy filter:"}, {"?coverage=failed", 0, "No matching devices"},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/ui/backup-coverage-fragment"+tc.query, nil))
		if w.Code != 200 || strings.Count(w.Body.String(), "data-coverage-device=") != tc.count || !strings.Contains(w.Body.String(), tc.contains) {
			t.Fatalf("%s: %d %s", tc.query, w.Code, w.Body.String())
		}
	}
}
