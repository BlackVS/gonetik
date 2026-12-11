package sqlite

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

var overdueBudgets = map[domain.JobKind]time.Duration{domain.JobConfigBackup: 12*time.Minute + 6*time.Second, domain.JobBinaryBackup: 18*time.Minute + 6*time.Second}

func overdueFixture(t *testing.T, st *Store) (int64, int64) {
	t.Helper()
	device, def := alertFixture(t, st)
	if _, err := st.db.Exec(`UPDATE job_definitions SET enabled = 1, cron_expr = 'CRON_TZ=UTC 0 0 * * 0' WHERE id = ?`, def); err != nil {
		t.Fatal(err)
	}
	return device, def
}

func checkOverdue(t *testing.T, st *Store, at time.Time, want int) []BackupAlert {
	t.Helper()
	if err := st.ReconcileBackupOverdue(context.Background(), at, overdueBudgets); err != nil {
		t.Fatal(err)
	}
	alerts, err := st.ListBackupAlerts(context.Background(), 100)
	if err != nil || len(alerts) != want {
		t.Fatalf("alerts at %s: %+v, %v; want %d", at, alerts, err, want)
	}
	return alerts
}

func TestBackupOverdueWeeklyBaselineSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "overdue.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	device, def := overdueFixture(t, st)
	monday := time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)
	sunday := monday.AddDate(0, 0, 6)
	checkOverdue(t, st, monday, 0)
	st.Close()
	st, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	checkOverdue(t, st, sunday.Add(59*time.Second), 0)
	alerts := checkOverdue(t, st, sunday.Add(time.Minute), 1)
	if alerts[0].Type != "backup_overdue" || alerts[0].DueAt == nil || !alerts[0].DueAt.Equal(sunday) || !alerts[0].LastSuccess.IsZero() || alerts[0].RunID != 0 {
		t.Fatalf("metadata: %+v", alerts)
	}
	checkOverdue(t, st, sunday.AddDate(0, 0, 7), 1)
	finishAlertRun(t, st, device, def, domain.JobConfigBackup, domain.JobFailed)
	checkOverdue(t, st, sunday.AddDate(0, 0, 7), 1)
	finishAlertRun(t, st, device, def, domain.JobConfigBackup, domain.JobSucceeded)
	alerts = checkOverdue(t, st, time.Now(), 2)
	if alerts[0].Type != "backup_recovered" {
		t.Fatalf("recovery: %+v", alerts)
	}
}

func TestBackupOverduePendingBudgetAndFreshSuccess(t *testing.T) {
	for _, state := range []string{"queued", "running", "succeeded"} {
		t.Run(state, func(t *testing.T) {
			st, err := Open(filepath.Join(t.TempDir(), "pending.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			device, def := overdueFixture(t, st)
			due := time.Date(2026, 10, 11, 0, 0, 0, 0, time.UTC)
			checkOverdue(t, st, due.AddDate(0, 0, -6), 0)
			id, _, err := st.EnqueueRun(context.Background(), domain.JobConfigBackup, device, def)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := st.db.Exec(`UPDATE job_runs SET state=?, queued_at=?, finished_at=?, attempt=2, next_attempt_at=? WHERE id=?`, state, due.Format(time.RFC3339), due.Add(30*time.Second).Format(time.RFC3339), due.Add(2*time.Minute).Format(time.RFC3339), id); err != nil {
				t.Fatal(err)
			}
			checkOverdue(t, st, due.Add(time.Minute), 0)
			want := 1
			if state == "succeeded" {
				want = 0
			}
			checkOverdue(t, st, due.Add(overdueBudgets[domain.JobConfigBackup]), want)
		})
	}
}

func TestBackupOverdueExistingSuccessAndIndependentDefinitions(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "history.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	device, def := overdueFixture(t, st)
	due := time.Date(2026, 10, 11, 0, 0, 0, 0, time.UTC)
	id := finishAlertRun(t, st, device, def, domain.JobConfigBackup, domain.JobSucceeded)
	if _, err := st.db.Exec(`UPDATE job_runs SET finished_at=? WHERE id=?`, due.AddDate(0, 0, -6).Format(time.RFC3339), id); err != nil {
		t.Fatal(err)
	}
	// A successful manual backup cannot satisfy this scheduled definition.
	finishAlertRun(t, st, device, 0, domain.JobConfigBackup, domain.JobSucceeded)
	alerts := checkOverdue(t, st, due.Add(time.Minute), 1)
	if alerts[0].LastSuccess.IsZero() {
		t.Fatal("missing prior success")
	}
	binary, err := st.CreateJobDef(context.Background(), domain.JobDefinition{Name: "binary", Kind: domain.JobBinaryBackup, Enabled: true, CronExpr: "CRON_TZ=UTC 0 0 * * 0", Targets: domain.TargetSelector{Devices: []int64{device}}})
	if err != nil {
		t.Fatal(err)
	}
	checkOverdue(t, st, due.Add(time.Minute), 1)
	alerts = checkOverdue(t, st, due.AddDate(0, 0, 7).Add(time.Minute), 2)
	if alerts[0].DefinitionID != binary || alerts[0].BackupType != "binary" {
		t.Fatalf("independence: %+v", alerts)
	}
}

func TestBackupOverdueExclusionsAndChangedBaseline(t *testing.T) {
	for name, expr := range map[string]string{"empty": "", "invalid": "invalid", "interval": "@every 1h", "disabled": "CRON_TZ=UTC 0 0 * * 0"} {
		t.Run(name, func(t *testing.T) {
			st, err := Open(filepath.Join(t.TempDir(), "excluded.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			_, def := overdueFixture(t, st)
			at := time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)
			checkOverdue(t, st, at, 0)
			if _, err := st.db.Exec(`UPDATE job_definitions SET cron_expr=?, enabled=? WHERE id=?`, expr, expr != "CRON_TZ=UTC 0 0 * * 0", def); err != nil {
				t.Fatal(err)
			}
			checkOverdue(t, st, at.AddDate(0, 0, 7), 0)
			if _, err := st.db.Exec(`UPDATE job_definitions SET cron_expr='CRON_TZ=UTC 0 0 * * 0', enabled=1 WHERE id=?`, def); err != nil {
				t.Fatal(err)
			}
			checkOverdue(t, st, at.AddDate(0, 0, 7), 0)
			checkOverdue(t, st, at.AddDate(0, 0, 14), 1)
		})
	}
}

func TestBackupOverdueConcurrentEvaluators(t *testing.T) {
	path := filepath.Join(t.TempDir(), "concurrent.db")
	a, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	overdueFixture(t, a)
	at := time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)
	checkOverdue(t, a, at, 0)
	b, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	var wg sync.WaitGroup
	for _, st := range []*Store{a, b} {
		wg.Add(1)
		go func(st *Store) {
			defer wg.Done()
			if err := st.ReconcileBackupOverdue(context.Background(), at.AddDate(0, 0, 7), overdueBudgets); err != nil {
				t.Error(err)
			}
		}(st)
	}
	wg.Wait()
	checkOverdue(t, a, at.AddDate(0, 0, 7), 1)
}

func TestBackupOverdueTimezoneAndSelectorChanges(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "selectors.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	device, def := overdueFixture(t, st)
	at := time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)
	checkOverdue(t, st, at, 0)
	// A changed calendar gets a new baseline, rather than inheriting the missed slot.
	if _, err := st.db.Exec(`UPDATE job_definitions SET cron_expr='CRON_TZ=Asia/Tokyo 0 0 * * 0' WHERE id=?`, def); err != nil {
		t.Fatal(err)
	}
	checkOverdue(t, st, at.AddDate(0, 0, 7), 0)
	// Tokyo Sunday midnight is Saturday 15:00 UTC.
	due := time.Date(2026, 10, 17, 15, 0, 0, 0, time.UTC)
	checkOverdue(t, st, due, 0)
	alerts := checkOverdue(t, st, due.Add(time.Minute), 1)
	if alerts[0].DueAt == nil || !alerts[0].DueAt.Equal(due) {
		t.Fatalf("timezone: %+v", alerts)
	}
	// Empty resolved group selection excludes the old device. Returning to it
	// starts a fresh baseline, even though the calendar itself is unchanged.
	if _, err := st.db.Exec(`UPDATE job_definitions SET target_selector='{"groups":["absent"]}' WHERE id=?`, def); err != nil {
		t.Fatal(err)
	}
	checkOverdue(t, st, due.AddDate(0, 0, 7), 1)
	finishAlertRun(t, st, device, def, domain.JobConfigBackup, domain.JobSucceeded)
	if _, err := st.db.Exec(`UPDATE job_definitions SET target_selector=? WHERE id=?`, `{"devices":[`+fmt.Sprint(device)+`]}`, def); err != nil {
		t.Fatal(err)
	}
	checkOverdue(t, st, time.Now().AddDate(0, 0, 8), 2)
}
