package webui

import (
	"context"
	"database/sql"
	"fmt"
	"github.com/robfig/cron/v3"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/jobs"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/go-chi/chi/v5"
)

func TestJobRunNow(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "jobs.db")
	st, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	handler := func(s Sessions) http.Handler {
		root := chi.NewRouter()
		root.Mount("/ui", Handler(Config{Store: st, Engine: jobs.New(st, nil, nil, slog.New(slog.DiscardHandler), 1), Sessions: s, Logger: slog.New(slog.DiscardHandler)}))
		return root
	}
	admin, reader := handler(fakeSessions{}), handler(readSessions{})
	post := func(h http.Handler, id int64, csrf bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", fmt.Sprintf("/ui/jobs/%d/run", id), strings.NewReader("kind=facts&devices=999"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if csrf {
			r.Header.Set("X-CSRF-Token", "csrf-test")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	first, err := st.CreateDevice(ctx, domain.Device{Name: "one", Address: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	second, err := st.CreateDevice(ctx, domain.Device{Name: "two", Address: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	group, err := st.CreateGroup(ctx, "selected", false)
	if err != nil {
		t.Fatal(err)
	}
	if err = st.AddGroupMember(ctx, group, first); err != nil {
		t.Fatal(err)
	}
	defID, err := st.CreateJobDef(ctx, domain.JobDefinition{Name: "weekly", Kind: domain.JobConfigBackup, CronExpr: "0 2 * * 0", Targets: domain.TargetSelector{Groups: []string{"selected"}}, Params: map[string]string{"sensitive": "true"}, Enabled: false})
	if err != nil {
		t.Fatal(err)
	}
	before, err := st.JobDefByID(ctx, defID)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		h      http.Handler
		csrf   bool
		status int
	}{{reader, true, 403}, {admin, false, 403}, {admin, true, 303}, {admin, true, 303}} {
		w := post(tc.h, defID, tc.csrf)
		if w.Code != tc.status {
			t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
		}
	}
	runs, err := st.ListRuns(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 1 || runs[0].DeviceID != first || runs[0].DefinitionID != defID || runs[0].Kind != domain.JobConfigBackup || runs[0].State != domain.JobQueued {
		t.Fatalf("saved job not preserved/deduped: %+v", runs)
	}
	after, err := st.JobDefByID(ctx, defID)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("definition changed: %+v", after)
	}
	// Membership is resolved again for each manual trigger.
	if err = st.AddGroupMember(ctx, group, second); err != nil {
		t.Fatal(err)
	}
	if w := post(admin, defID, true); w.Code != 303 {
		t.Fatal(w.Body.String())
	}
	runs, err = st.ListRuns(ctx, 100)
	if err != nil || len(runs) != 2 {
		t.Fatalf("runs=%+v err=%v", runs, err)
	}
	if w := post(admin, 9999, true); w.Code != 404 {
		t.Fatalf("missing status=%d", w.Code)
	}
	empty, err := st.CreateJobDef(ctx, domain.JobDefinition{Name: "empty", Kind: domain.JobFacts, CronExpr: "0 2 * * 0", Targets: domain.TargetSelector{Tags: []string{"missing"}}, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	w := post(admin, empty, true)
	if w.Code != 303 {
		t.Fatal(w.Body.String())
	}
	page := httptest.NewRecorder()
	admin.ServeHTTP(page, httptest.NewRequest("GET", w.Header().Get("Location"), nil))
	if !strings.Contains(page.Body.String(), "No devices match") {
		t.Fatal("missing empty-target feedback")
	}
	// A database failure on the second target must not claim that no work ran.
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_, err = raw.Exec(fmt.Sprintf(`CREATE TRIGGER fail_second_run BEFORE INSERT ON job_runs WHEN NEW.device_id=%d AND NEW.kind='facts' BEGIN SELECT RAISE(ABORT,'fixture'); END`, second))
	if err != nil {
		t.Fatal(err)
	}
	partial, err := st.CreateJobDef(ctx, domain.JobDefinition{Name: "partial", Kind: domain.JobFacts, CronExpr: "0 2 * * 0", Targets: domain.TargetSelector{Devices: []int64{first, second}}, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	w = post(admin, partial, true)
	if w.Code != 500 || !strings.Contains(w.Body.String(), "1 new runs queued") {
		t.Fatalf("partial status=%d body=%s", w.Code, w.Body.String())
	}
	runs, err = st.ListRuns(ctx, 100)
	if err != nil || len(runs) != 3 {
		t.Fatalf("partial runs=%+v err=%v", runs, err)
	}
}

func TestJobRunNowBackupCoverage(t *testing.T) {
	ctx := context.Background()
	h, st := testUI(t)
	device, err := st.CreateDevice(ctx, domain.Device{Name: "coverage", Address: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	defID, err := st.CreateJobDef(ctx, domain.JobDefinition{Name: "weekly", Kind: domain.JobConfigBackup, CronExpr: "CRON_TZ=UTC 0 2 * * 0", Targets: domain.TargetSelector{Devices: []int64{device}}, Params: map[string]string{}, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", fmt.Sprintf("/ui/jobs/%d/run", defID), nil)
	req.Header.Set("X-CSRF-Token", "csrf-test")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 303 {
		t.Fatal(w.Body.String())
	}
	runs, err := st.ListRuns(ctx, 10)
	if err != nil || len(runs) != 1 {
		t.Fatalf("runs=%+v err=%v", runs, err)
	}
	if ok, err := st.MarkRunning(ctx, runs[0].ID); err != nil || !ok {
		t.Fatalf("mark running: %v %v", ok, err)
	}
	if _, err = st.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: device, SHA256: "fixture"}, []byte{1}, []byte{2}); err != nil {
		t.Fatal(err)
	}
	if err = st.FinishRun(ctx, runs[0].ID, domain.JobSucceeded, "", ""); err != nil {
		t.Fatal(err)
	}
	coverage, err := st.BackupCoverage(ctx, time.Now())
	if err != nil || len(coverage) != 1 || len(coverage[0].Schedules) != 1 {
		t.Fatalf("coverage=%+v err=%v", coverage, err)
	}
	c := coverage[0].Schedules[0]
	schedule, err := cron.ParseStandard("CRON_TZ=UTC 0 2 * * 0")
	if err != nil {
		t.Fatal(err)
	}
	if c.Status != "current" || c.LastSuccess.IsZero() || !c.NextDue.Equal(schedule.Next(c.LastSuccess)) {
		t.Fatalf("manual definition success not reflected: %+v", c)
	}
	if err = st.SetJobDefEnabled(ctx, defID, false); err != nil {
		t.Fatal(err)
	}
	coverage, err = st.BackupCoverage(ctx, time.Now())
	if err != nil || coverage[0].EffectiveSchedules != 0 {
		t.Fatalf("disabled coverage=%+v err=%v", coverage, err)
	}
}

func TestJobRunNowKinds(t *testing.T) {
	for _, kind := range []domain.JobKind{domain.JobBinaryBackup, domain.JobUpdateCheck, domain.JobFacts, domain.JobConfigAudit, "unknown"} {
		t.Run(string(kind), func(t *testing.T) {
			h, st := testUI(t)
			ctx := context.Background()
			device, err := st.CreateDevice(ctx, domain.Device{Name: "fixture", Address: "127.0.0.1"})
			if err != nil {
				t.Fatal(err)
			}
			id, err := st.CreateJobDef(ctx, domain.JobDefinition{Name: "fixture", Kind: kind, CronExpr: "0 2 * * 0", Targets: domain.TargetSelector{Devices: []int64{device}}, Params: map[string]string{}, Enabled: true})
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest("POST", fmt.Sprintf("/ui/jobs/%d/run", id), nil)
			req.Header.Set("X-CSRF-Token", "csrf-test")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			runs, err := st.ListRuns(ctx, 10)
			if err != nil {
				t.Fatal(err)
			}
			if kind == "unknown" {
				if w.Code != 400 || len(runs) != 0 {
					t.Fatalf("unknown kind queued: %d %+v", w.Code, runs)
				}
				return
			}
			if w.Code != 303 || len(runs) != 1 || runs[0].Kind != kind || runs[0].DefinitionID != id {
				t.Fatalf("saved kind lost: %d %+v", w.Code, runs)
			}
		})
	}
}
