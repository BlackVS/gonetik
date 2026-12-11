package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

func alertFixture(t *testing.T, st *Store) (int64, int64) {
	t.Helper()
	ctx := context.Background()
	device, err := st.CreateDevice(ctx, domain.Device{Name: "fixture", Address: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	def, err := st.CreateJobDef(ctx, domain.JobDefinition{Name: "weekly", Kind: domain.JobConfigBackup, CronExpr: "@weekly", Targets: domain.TargetSelector{Devices: []int64{device}}})
	if err != nil {
		t.Fatal(err)
	}
	return device, def
}

func finishAlertRun(t *testing.T, st *Store, device, def int64, kind domain.JobKind, state domain.JobState) int64 {
	t.Helper()
	ctx := context.Background()
	id, _, err := st.EnqueueRun(ctx, kind, device, def)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := st.MarkRunning(ctx, id); err != nil || !ok {
		t.Fatalf("mark running: %v %v", ok, err)
	}
	if err := st.FinishBackupRun(ctx, id, state, "secret-output", "secret-error", "secret-error"); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestBackupAlertsTransitionsSurviveRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alerts.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()
	device, def := alertFixture(t, st)
	finishAlertRun(t, st, device, def, domain.JobConfigBackup, domain.JobSucceeded)
	first := finishAlertRun(t, st, device, def, domain.JobConfigBackup, domain.JobFailed)
	if err := st.FinishBackupRun(ctx, first, domain.JobFailed, "", "", ""); err != nil {
		t.Fatal(err)
	}
	st.Close()
	st, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	finishAlertRun(t, st, device, def, domain.JobConfigBackup, domain.JobFailed)
	finishAlertRun(t, st, device, def, domain.JobConfigBackup, domain.JobSucceeded)
	finishAlertRun(t, st, device, def, domain.JobConfigBackup, domain.JobSucceeded)
	alerts, err := st.ListBackupAlerts(ctx, 50)
	if err != nil || len(alerts) != 2 {
		t.Fatalf("transitions: %+v %v", alerts, err)
	}
	if alerts[0].Type != "backup_recovered" || alerts[1].Type != "backup_failed" || alerts[1].LastSuccess.IsZero() {
		t.Fatalf("metadata: %+v", alerts)
	}
	if alerts[0].EventID == alerts[1].EventID || alerts[1].EventID == "" {
		t.Fatal("missing unique event identity")
	}
	body, _ := json.Marshal(alerts)
	if strings.Contains(string(body), "secret-") {
		t.Fatalf("leaked body: %s", body)
	}
	finishAlertRun(t, st, device, def, domain.JobConfigBackup, domain.JobFailed)
	alerts, _ = st.ListBackupAlerts(ctx, 50)
	if len(alerts) != 3 {
		t.Fatal("new incident did not alert")
	}
}

func TestBackupAlertsIndependentTypesAndScope(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	device, plain := alertFixture(t, st)
	sensitive, err := st.CreateJobDef(ctx, domain.JobDefinition{Name: "sensitive", Kind: domain.JobConfigBackup, Params: map[string]string{"sensitive": "true"}})
	if err != nil {
		t.Fatal(err)
	}
	binary, err := st.CreateJobDef(ctx, domain.JobDefinition{Name: "binary", Kind: domain.JobBinaryBackup})
	if err != nil {
		t.Fatal(err)
	}
	finishAlertRun(t, st, device, plain, domain.JobConfigBackup, domain.JobFailed)
	finishAlertRun(t, st, device, sensitive, domain.JobConfigBackup, domain.JobFailed)
	finishAlertRun(t, st, device, binary, domain.JobBinaryBackup, domain.JobFailed)
	finishAlertRun(t, st, device, 0, domain.JobConfigBackup, domain.JobSucceeded)
	finishAlertRun(t, st, device, plain, domain.JobConfigBackup, domain.JobSucceeded)
	alerts, err := st.ListBackupAlerts(ctx, 50)
	if err != nil || len(alerts) != 4 {
		t.Fatalf("scope: %+v %v", alerts, err)
	}
	if alerts[0].BackupType != "plain" || alerts[1].BackupType != "binary" || alerts[2].BackupType != "sensitive" {
		t.Fatalf("types: %+v", alerts)
	}
	if err := st.DeleteJobDef(ctx, sensitive); err != nil {
		t.Fatal(err)
	}
	alerts, _ = st.ListBackupAlerts(ctx, 50)
	if len(alerts) != 3 {
		t.Fatal("deleted definition retained pending alert")
	}
}

func TestBackupAlertsDeliveryLeaseAndLimit(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	device, def := alertFixture(t, st)
	finishAlertRun(t, st, device, def, domain.JobConfigBackup, domain.JobFailed)
	finishAlertRun(t, st, device, def, domain.JobConfigBackup, domain.JobSucceeded)
	at := time.Now().UTC().Add(time.Second)
	first, err := st.ClaimBackupAlert(ctx, "a", at)
	if err != nil {
		t.Fatal(err)
	}
	// Another sender cannot duplicate an active claim or deliver recovery first.
	if _, err := st.ClaimBackupAlert(ctx, "b", at); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("claim stolen: %v", err)
	}
	second, err := st.ClaimBackupAlert(ctx, "b", at.Add(61*time.Second))
	if err != nil || second.EventID != first.EventID || second.Attempts != 2 {
		t.Fatalf("lease recovery: %+v %v", second, err)
	}
	if err := st.CompleteBackupAlert(ctx, first, "a", true, at); err != nil {
		t.Fatal(err)
	}
	rows, _ := st.ListBackupAlerts(ctx, 50)
	if rows[1].DeliveryState != "sending" {
		t.Fatal("stale completion was accepted")
	}
	if err := st.CompleteBackupAlert(ctx, second, "b", false, at); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ClaimBackupAlert(ctx, "c", at.Add(time.Minute)); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("retry backoff bypassed")
	}
	third, err := st.ClaimBackupAlert(ctx, "c", at.Add(3*time.Minute))
	if err != nil || third.Attempts != 3 {
		t.Fatalf("third: %+v %v", third, err)
	}
	// A crash after the final reserved attempt is unknown, not silently sent.
	recovery, err := st.ClaimBackupAlert(ctx, "d", at.Add(5*time.Minute))
	if err != nil || recovery.Type != "backup_recovered" {
		t.Fatalf("recovery: %+v %v", recovery, err)
	}
	rows, _ = st.ListBackupAlerts(ctx, 50)
	if rows[1].DeliveryState != "failed" || rows[1].Attempts != 3 || !strings.Contains(rows[1].DeliveryError, "unknown") {
		t.Fatalf("final crash: %+v", rows)
	}
	if err := st.CompleteBackupAlert(ctx, recovery, "d", true, at); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ClaimBackupAlert(ctx, "e", at.Add(time.Hour)); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("exhausted event retried: %v", err)
	}
}

func TestBackupAlertOutcomeAndOutboxAreAtomic(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	device, def := alertFixture(t, st)
	id, _, err := st.EnqueueRun(ctx, domain.JobConfigBackup, device, def)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = st.MarkRunning(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err = st.db.Exec(`CREATE TRIGGER reject_alert BEFORE INSERT ON backup_alerts BEGIN SELECT RAISE(ABORT, 'fixture'); END`); err != nil {
		t.Fatal(err)
	}
	if err = st.FinishBackupRun(ctx, id, domain.JobFailed, "", "", ""); err == nil {
		t.Fatal("expected rollback")
	}
	runs, err := st.ListRuns(ctx, 10)
	if err != nil || runs[0].State != domain.JobRunning {
		t.Fatalf("outcome committed without alert: %+v %v", runs, err)
	}
	if _, err = st.db.Exec(`DROP TRIGGER reject_alert`); err != nil {
		t.Fatal(err)
	}
	if err = st.FinishBackupRun(ctx, id, domain.JobFailed, "", "", ""); err != nil {
		t.Fatal(err)
	}
	alerts, _ := st.ListBackupAlerts(ctx, 10)
	if len(alerts) != 1 {
		t.Fatal("rolled-back incident suppressed retry")
	}
}

func TestBackupAlertClaimAcrossStoreConnections(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shared.db")
	first, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	device, def := alertFixture(t, first)
	finishAlertRun(t, first, device, def, domain.JobConfigBackup, domain.JobFailed)
	start := make(chan struct{})
	results := make(chan error, 2)
	at := time.Now().Add(time.Second)
	for i, st := range []*Store{first, second} {
		go func(owner string, st *Store) {
			<-start
			_, err := st.ClaimBackupAlert(context.Background(), owner, at)
			results <- err
		}(string(rune('a'+i)), st)
	}
	close(start)
	wins, misses := 0, 0
	for range 2 {
		err := <-results
		if err == nil {
			wins++
		} else if errors.Is(err, sql.ErrNoRows) {
			misses++
		} else {
			t.Fatal(err)
		}
	}
	if wins != 1 || misses != 1 {
		t.Fatalf("claims: %d winners, %d misses", wins, misses)
	}
}
