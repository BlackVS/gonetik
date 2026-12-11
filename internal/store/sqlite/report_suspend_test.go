package sqlite

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
)

func seedReport(t *testing.T, s *Store, name string) (int64, int64) {
	t.Helper()
	ctx := context.Background()
	id, err := s.CreateJobDef(ctx, domain.JobDefinition{Name: name, Kind: domain.JobReport, CronExpr: "CRON_TZ=UTC 0 5 * * 1", Enabled: true, Params: map[string]string{"sections": "storage", "recipients": "operator@example.test"}})
	if err != nil {
		t.Fatal(err)
	}
	d, err := s.JobDefByID(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	run, ok, err := s.EnqueueReport(ctx, id, JobDefinitionVersion(d), true)
	if err != nil || !ok {
		t.Fatal(run, ok, err)
	}
	return id, run
}
func TestSuspendReportsOffline(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "test.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	first, queued := seedReport(t, s, "queued")
	_, started := seedReport(t, s, "started")
	if _, err = s.SuspendReports(ctx); err == nil {
		t.Fatal("ordinary owner allowed suspension")
	}
	if _, err = s.db.Exec(`UPDATE job_runs SET state='running' WHERE id=?`, started); err != nil {
		t.Fatal(err)
	}
	if err = s.StartReportSend(ctx, started); err != nil {
		t.Fatal(err)
	}
	other, err := s.CreateJobDef(ctx, domain.JobDefinition{Name: "ordinary", Kind: domain.JobFacts, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = OpenForMaintenance(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	result, err := s.SuspendReports(ctx)
	if err != nil || result.DisabledSchedules != 2 || result.CancelledRuns != 2 || result.SubmissionStarted != 1 {
		t.Fatal(result, err)
	}
	for _, id := range []int64{queued, started} {
		var state, detail string
		if err = s.db.QueryRow(`SELECT state,error FROM job_runs WHERE id=?`, id).Scan(&state, &detail); err != nil || state != "cancelled" {
			t.Fatal(state, detail, err)
		}
		if id == started && !strings.Contains(detail, "may have been accepted") {
			t.Fatal(detail)
		}
	}
	_, sendStarted, err := s.ReportRun(ctx, started)
	if err != nil || !sendStarted {
		t.Fatal("submission evidence lost", err)
	}
	d, _ := s.JobDefByID(ctx, other)
	if !d.Enabled {
		t.Fatal("changed non-report schedule")
	}
	d, _ = s.JobDefByID(ctx, first)
	if d.Enabled {
		t.Fatal("schedule still enabled")
	}
	if _, _, err = s.EnqueueReport(ctx, first, JobDefinitionVersion(d), true); err == nil {
		t.Fatal("disabled schedule admitted")
	}
	if _, err = s.RequeueStale(ctx); err != nil {
		t.Fatal(err)
	}
	var pending int
	if err = s.db.QueryRow(`SELECT COUNT(*) FROM job_runs WHERE kind='report' AND state IN ('queued','running')`).Scan(&pending); err != nil || pending != 0 {
		t.Fatal(pending, err)
	}
	again, err := s.SuspendReports(ctx)
	if err != nil || again != (ReportSuspension{}) {
		t.Fatal(again, err)
	}
}
func TestSuspendReportsRollsBackWithAuditFailure(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "test.db")
	s, err := OpenForMaintenance(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	id, run := seedReport(t, s, "report")
	if _, err = s.db.Exec(`CREATE TRIGGER refuse_report_audit BEFORE INSERT ON audit_log WHEN NEW.action='report.suspended_offline' BEGIN SELECT RAISE(ABORT,'fixture'); END`); err != nil {
		t.Fatal(err)
	}
	result, err := s.SuspendReports(ctx)
	if err == nil || result != (ReportSuspension{}) {
		t.Fatal(result, err)
	}
	d, _ := s.JobDefByID(ctx, id)
	var state string
	if err = s.db.QueryRow(`SELECT state FROM job_runs WHERE id=?`, run).Scan(&state); err != nil || !d.Enabled || state != "queued" {
		t.Fatal(d, state, err)
	}
}
func TestEnqueueReportCommitFailureHasNoAdmission(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	id, run := seedReport(t, s, "report")
	if _, err := s.db.Exec(`UPDATE job_runs SET state='failed' WHERE id=?`, run); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{`CREATE TABLE commit_parent(id INTEGER PRIMARY KEY)`, `CREATE TABLE commit_child(id INTEGER REFERENCES commit_parent(id) DEFERRABLE INITIALLY DEFERRED)`, `CREATE TRIGGER fail_report_commit AFTER INSERT ON report_runs BEGIN INSERT INTO commit_child(id) VALUES(99); END`} {
		if _, err := s.db.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	d, _ := s.JobDefByID(ctx, id)
	got, admitted, err := s.EnqueueReport(ctx, id, JobDefinitionVersion(d), true)
	if err == nil || got != 0 || admitted {
		t.Fatal("ambiguous admission", got, admitted, err)
	}
	var count int
	if err = s.db.QueryRow(`SELECT COUNT(*) FROM report_runs`).Scan(&count); err != nil || count != 1 {
		t.Fatal("partial commit", count, err)
	}
}
