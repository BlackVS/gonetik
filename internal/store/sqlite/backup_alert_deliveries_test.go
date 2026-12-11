package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

func TestBackupAlertResultDelayAndFencing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { st.Close() }()
	device, def := alertFixture(t, st)
	finishAlertRun(t, st, device, def, domain.JobConfigBackup, domain.JobFailed)
	ctx := context.Background()
	if err := st.RouteBackupAlerts(ctx, []string{"telegram"}); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Truncate(time.Second).Add(time.Second)
	first, err := st.ClaimBackupAlertDelivery(ctx, "telegram", "first", at)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CompleteBackupAlertResult(ctx, first, "first", BackupDeliveryRateLimited, time.Hour, at); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ClaimBackupAlertDelivery(ctx, "telegram", "early", at.Add(time.Hour-time.Second)); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("early retry: %v", err)
	}
	second, err := st.ClaimBackupAlertDelivery(ctx, "telegram", "second", at.Add(time.Hour))
	if err != nil || second.Attempts != 2 {
		t.Fatalf("retry: %+v %v", second, err)
	}
	if err := st.CompleteBackupAlertResult(ctx, first, "first", BackupDeliveryRejected, 0, at); err != nil {
		t.Fatal(err)
	}
	if err := st.CompleteBackupAlertResult(ctx, first, "first", BackupDeliveryRateLimited, 24*time.Hour, at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	rows, _ := st.ListBackupAlertDeliveries(ctx, 10)
	if rows[0].DeliveryState != "sending" {
		t.Fatal("stale rejection overwrote lease")
	}
	for _, tc := range []struct {
		result BackupDeliveryResult
		delay  time.Duration
	}{
		{BackupDeliveryRateLimited, 0}, {BackupDeliveryRateLimited, 25 * time.Hour},
		{BackupDeliveryRetry, time.Second}, {"bad", 0},
	} {
		if err := st.CompleteBackupAlertResult(ctx, second, "second", tc.result, tc.delay, at); err == nil {
			t.Fatal("invalid result accepted")
		}
	}
	if err := st.CompleteBackupAlertResult(ctx, second, "second", BackupDeliveryRateLimited, time.Second, at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ClaimBackupAlertDelivery(ctx, "telegram", "early", at.Add(time.Hour+time.Minute)); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("hint shortened normal backoff: %v", err)
	}
	third, err := st.ClaimBackupAlertDelivery(ctx, "telegram", "third", at.Add(time.Hour+2*time.Minute))
	if err != nil || third.Attempts != 3 {
		t.Fatalf("third: %+v %v", third, err)
	}
	if err := st.CompleteBackupAlertResult(ctx, third, "third", BackupDeliveryRateLimited, 24*time.Hour, at.Add(2*time.Hour+time.Nanosecond)); err != nil {
		t.Fatal(err)
	}
	rows, _ = st.ListBackupAlertDeliveries(ctx, 10)
	if rows[0].DeliveryState != "failed" || rows[0].Attempts != 3 {
		t.Fatalf("rate delay bypassed budget: %+v", rows)
	}
	other, err := st.CreateDevice(ctx, domain.Device{Name: "second", Address: "127.0.0.2"})
	if err != nil {
		t.Fatal(err)
	}
	finishAlertRun(t, st, other, def, domain.JobConfigBackup, domain.JobFailed)
	if err := st.RouteBackupAlerts(ctx, []string{"telegram", "email"}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ClaimBackupAlertDelivery(ctx, "telegram", "other", at.Add(26*time.Hour-time.Second)); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("restart or another device bypassed cooldown: %v", err)
	}
	if _, err := st.ClaimBackupAlertDelivery(ctx, "email", "other", at.Add(3*time.Hour)); err != nil {
		t.Fatalf("cooldown blocked another destination: %v", err)
	}
	if _, err := st.ClaimBackupAlertDelivery(ctx, "telegram", "other", at.Add(26*time.Hour)); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("cooldown rounded down: %v", err)
	}
	if _, err := st.ClaimBackupAlertDelivery(ctx, "telegram", "other", at.Add(26*time.Hour+time.Second)); err != nil {
		t.Fatalf("cooldown did not expire: %v", err)
	}
}

func TestBackupAlertDeliveryMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	files, err := migrations.ReadDir("migrations")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if f.Name() >= "0022_backup_alert_deliveries.sql" {
			continue
		}
		body, err := migrations.ReadFile("migrations/" + f.Name())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(string(body)); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`INSERT INTO schema_migrations VALUES (?, ?)`, strings.TrimSuffix(f.Name(), ".sql"), now()); err != nil {
			t.Fatal(err)
		}
	}
	legacy := &Store{db: db}
	device, def := alertFixture(t, legacy)
	ctx := context.Background()
	states := []string{"pending", "sending", "sent", "failed"}
	for i, state := range states {
		_, err := db.Exec(`INSERT INTO backup_alerts(event_id, device_id, definition_id, run_id, event_type, backup_type, device_name, created_at, last_success, reason,
 delivery_state, attempts, next_attempt_at, lease_owner, lease_until, delivery_error)
 VALUES (?, ?, ?, 1, 'backup_failed', 'plain', 'fixture', '2026-01-01T00:00:00Z', '', 'safe reason', ?, ?, '2099-01-01T00:00:00Z', 'owner', '2099-01-02T00:00:00Z', 'safe error')`, fmt.Sprint(i), device, def, state, i)
		if err != nil {
			t.Fatal(err)
		}
	}
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var mismatches int
	err = st.db.QueryRow(`SELECT COUNT(*) FROM backup_alerts a LEFT JOIN backup_alert_deliveries d ON d.alert_id = a.id
 WHERE d.alert_id IS NULL OR d.destination != 'webhook' OR a.routed != 1
 OR d.delivery_state != a.delivery_state OR d.attempts != a.attempts OR d.next_attempt_at != a.next_attempt_at
 OR d.lease_owner != a.lease_owner OR d.lease_until != a.lease_until OR d.delivery_error != a.delivery_error`).Scan(&mismatches)
	if err != nil || mismatches != 0 {
		t.Fatalf("migration changed delivery state: %d %v", mismatches, err)
	}
	before, err := st.ListBackupAlertDeliveries(ctx, 50)
	if err != nil || len(before) != 4 {
		t.Fatalf("migrated rows: %+v %v", before, err)
	}
	if err := st.RouteBackupAlerts(ctx, []string{"email"}); err != nil {
		t.Fatal(err)
	}
	if err := st.migrate(); err != nil {
		t.Fatal(err)
	}
	after, err := st.ListBackupAlertDeliveries(ctx, 50)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatalf("history replayed or changed: %+v %v", after, err)
	}
	if _, err := st.ClaimBackupAlert(ctx, "new-owner", time.Now()); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("migration bypassed retry time or lease: %v", err)
	}
}

func TestBackupAlertDestinationsIndependentAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "deliveries.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()
	device, def := alertFixture(t, st)
	finishAlertRun(t, st, device, def, domain.JobConfigBackup, domain.JobFailed)
	finishAlertRun(t, st, device, def, domain.JobConfigBackup, domain.JobSucceeded)
	if err := st.RouteBackupAlerts(ctx, []string{"telegram", "email"}); err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(time.Second)
	claim := func(destination, owner string, at time.Time) BackupAlertDelivery {
		t.Helper()
		d, err := st.ClaimBackupAlertDelivery(ctx, destination, owner, at)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	complete := func(d BackupAlertDelivery, owner string, sent bool, at time.Time) {
		t.Helper()
		if err := st.CompleteBackupAlertDelivery(ctx, d, owner, sent, at); err != nil {
			t.Fatal(err)
		}
	}
	mail := claim("email", "a", at)
	telegram := claim("telegram", "b", at)
	if mail.EventID != telegram.EventID || mail.Attempts != 1 || telegram.Attempts != 1 {
		t.Fatalf("independent first attempts: %+v %+v", mail, telegram)
	}
	complete(telegram, "b", true, at)
	complete(mail, "a", false, at)
	st.Close()
	st, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	// Reconfiguration cannot add a recipient to an already routed event.
	if err := st.RouteBackupAlerts(ctx, []string{"replacement"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ClaimBackupAlertDelivery(ctx, "replacement", "c", at); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("recipient changed: %v", err)
	}
	if _, err := st.ClaimBackupAlertDelivery(ctx, "email", "c", at); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("retry time or incident order bypassed: %v", err)
	}
	recovery := claim("telegram", "c", at)
	if recovery.Type != "backup_recovered" || recovery.Attempts != 1 {
		t.Fatalf("successful destination repeated failure: %+v", recovery)
	}
	complete(recovery, "c", true, at)
	second := claim("email", "same-owner", at.Add(time.Minute))
	third := claim("email", "same-owner", at.Add(2*time.Minute))
	if second.Attempts != 2 || third.Attempts != 3 || third.EventID != mail.EventID {
		t.Fatalf("restart or expired lease lost attempts: %+v %+v", second, third)
	}
	// Matching owner is insufficient: the attempt number also fences completion.
	complete(second, "same-owner", true, at)
	complete(third, "wrong-owner", true, at)
	rows, err := st.ListBackupAlertDeliveries(ctx, 50)
	if err != nil || len(rows) != 4 || rows[2].DeliveryState != "sending" || rows[2].Attempts != 3 {
		t.Fatalf("stale completion accepted: %+v %v", rows, err)
	}
	recovery = claim("email", "last", at.Add(3*time.Minute))
	if recovery.Type != "backup_recovered" {
		t.Fatalf("expired final attempt blocked recovery: %+v", recovery)
	}
	complete(third, "same-owner", true, at)
	complete(recovery, "last", true, at)
	for _, dest := range []string{"email", "telegram"} {
		if _, err := st.ClaimBackupAlertDelivery(ctx, dest, "x", at.Add(time.Hour)); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("completed or exhausted event repeated on %s: %v", dest, err)
		}
	}
	rows, _ = st.ListBackupAlertDeliveries(ctx, 50)
	if rows[2].DeliveryState != "failed" || !strings.Contains(rows[2].DeliveryError, "unknown") || rows[3].DeliveryState != "sent" {
		t.Fatalf("outcomes not independent: %+v", rows)
	}
	if err := st.DeleteJobDef(ctx, def); err != nil {
		t.Fatal(err)
	}
	rows, err = st.ListBackupAlertDeliveries(ctx, 50)
	if err != nil || len(rows) != 0 {
		t.Fatalf("delivery rows did not cascade: %+v %v", rows, err)
	}
}

func TestBackupAlertRoutingAtomicBoundedAndValidated(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	device, def := alertFixture(t, st)
	for i := 0; i < backupAlertRouteBatch+1; i++ {
		state := domain.JobFailed
		if i%2 == 1 {
			state = domain.JobSucceeded
		}
		finishAlertRun(t, st, device, def, domain.JobConfigBackup, state)
	}
	for _, ids := range [][]string{nil, {}, {""}, {"email", "email"}, {"https://example.test"}, {"user@example.test"}, {"with space"}, {strings.Repeat("a", 129)}, make([]string, 17)} {
		if err := st.RouteBackupAlerts(ctx, ids); err == nil {
			t.Fatalf("accepted invalid destinations: %q", ids)
		}
	}
	if _, err := st.db.Exec(`CREATE TRIGGER reject_delivery BEFORE INSERT ON backup_alert_deliveries WHEN NEW.destination = 'email' BEGIN SELECT RAISE(ABORT, 'fixture'); END`); err != nil {
		t.Fatal(err)
	}
	if err := st.RouteBackupAlerts(ctx, []string{"telegram", "email"}); err == nil {
		t.Fatal("expected routing failure")
	}
	var routed, deliveries int
	if err := st.db.QueryRow(`SELECT (SELECT COUNT(*) FROM backup_alerts WHERE routed = 1), (SELECT COUNT(*) FROM backup_alert_deliveries)`).Scan(&routed, &deliveries); err != nil || routed != 0 || deliveries != 0 {
		t.Fatalf("partial routing survived rollback: %d %d %v", routed, deliveries, err)
	}
	if _, err := st.db.Exec(`DROP TRIGGER reject_delivery`); err != nil {
		t.Fatal(err)
	}
	if err := st.RouteBackupAlerts(ctx, []string{"telegram", "email"}); err != nil {
		t.Fatal(err)
	}
	rows, err := st.ListBackupAlertDeliveries(ctx, 1000)
	if err != nil || len(rows) != 2*backupAlertRouteBatch {
		t.Fatalf("unbounded or partial batch: %d %v", len(rows), err)
	}
	if err := st.RouteBackupAlerts(ctx, []string{"new-recipient"}); err != nil {
		t.Fatal(err)
	}
	rows, err = st.ListBackupAlertDeliveries(ctx, 1000)
	if err != nil || len(rows) != 2*backupAlertRouteBatch+1 || rows[0].Destination != "new-recipient" {
		t.Fatalf("frozen set or next batch wrong: %+v %v", rows, err)
	}
	legacy, err := st.ListBackupAlerts(ctx, 50)
	if err != nil || len(legacy) != 0 {
		t.Fatalf("webhook view invented outcomes: %+v %v", legacy, err)
	}
}

func TestBackupAlertRoutingAcrossConnections(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shared.db")
	a, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	device, def := alertFixture(t, a)
	finishAlertRun(t, a, device, def, domain.JobConfigBackup, domain.JobFailed)
	start, results := make(chan struct{}), make(chan error, 2)
	for i, st := range []*Store{a, b} {
		go func() {
			<-start
			results <- st.RouteBackupAlerts(context.Background(), []string{fmt.Sprintf("set-%d-a", i), fmt.Sprintf("set-%d-b", i)})
		}()
	}
	close(start)
	for range 2 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	rows, err := a.ListBackupAlertDeliveries(context.Background(), 50)
	if err != nil || len(rows) != 2 || rows[0].Destination[:5] != rows[1].Destination[:5] {
		t.Fatalf("mixed routing sets: %+v %v", rows, err)
	}
}

func TestBackupAlertFinalLeaseExpiresWithoutNextEvent(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	device, def := alertFixture(t, st)
	finishAlertRun(t, st, device, def, domain.JobConfigBackup, domain.JobFailed)
	if err := st.RouteBackupAlerts(ctx, []string{"email"}); err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(time.Second)
	for i := 0; i < BackupAlertMaxAttempts; i++ {
		if _, err := st.ClaimBackupAlertDelivery(ctx, "email", "sender", at.Add(time.Duration(i)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.ClaimBackupAlertDelivery(ctx, "email", "sender", at.Add(3*time.Minute)); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("reserved extra attempt: %v", err)
	}
	rows, err := st.ListBackupAlertDeliveries(ctx, 50)
	if err != nil || len(rows) != 1 || rows[0].DeliveryState != "failed" || rows[0].Attempts != 3 || !strings.Contains(rows[0].DeliveryError, "unknown") {
		t.Fatalf("expiry rolled back without a next event: %+v %v", rows, err)
	}
}
