package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"github.com/BlackVS/gonetik/internal/domain"
	"path/filepath"
	"testing"
	"time"
)

func TestNotificationSuspensionPreservesHistoryWithoutReplay(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "state.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { st.Close() }()
	device, def := alertFixture(t, st)
	finishAlertRun(t, st, device, def, domain.JobConfigBackup, domain.JobFailed)
	dest := "email:v1:fixture"
	if err = st.RouteBackupAlerts(ctx, []string{dest}); err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(time.Second)
	sending, err := st.ClaimBackupAlertDelivery(ctx, dest, "sender", at)
	if err != nil {
		t.Fatal(err)
	}
	if err = st.SetNotificationChannelSuspended(ctx, "email", true, "operator"); err == nil {
		t.Fatal("suspended a live sender")
	}
	if err = st.CompleteBackupAlertResult(ctx, sending, "sender", BackupDeliveryRetry, 0, at); err != nil {
		t.Fatal(err)
	}
	if err = st.SetNotificationChannelSuspended(ctx, "email", true, "operator"); err != nil {
		t.Fatal(err)
	}
	// This recovery is deliberately never routed while the adapter is absent.
	finishAlertRun(t, st, device, def, domain.JobConfigBackup, domain.JobSucceeded)
	st.Close()
	st, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	states, err := st.NotificationChannelStates(ctx)
	if err != nil || len(states) != 1 || !states[0].Suspended {
		t.Fatal("suspension lost on restart", err)
	}
	if err = st.SetNotificationChannelSuspended(ctx, "email", false, "operator"); err != nil {
		t.Fatal(err)
	}
	if err = st.RouteBackupAlerts(ctx, []string{dest}); err != nil {
		t.Fatal(err)
	}
	rows, err := st.ListBackupAlertDeliveries(ctx, 10)
	if err != nil || len(rows) != 2 {
		t.Fatal(rows, err)
	}
	for _, row := range rows {
		if row.DeliveryState != "suspended" {
			t.Fatal("old event was reactivated", row)
		}
	}
	if _, err = st.ClaimBackupAlertDelivery(ctx, dest, "new", at.Add(time.Hour)); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("replayed suspended event", err)
	}
	finishAlertRun(t, st, device, def, domain.JobConfigBackup, domain.JobFailed)
	if err = st.RouteBackupAlerts(ctx, []string{dest}); err != nil {
		t.Fatal(err)
	}
	// A duplicate resume must not discard a newly admitted event.
	if err = st.SetNotificationChannelSuspended(ctx, "email", false, "operator"); err != nil {
		t.Fatal(err)
	}
	fresh, err := st.ClaimBackupAlertDelivery(ctx, dest, "new", at.Add(time.Hour))
	if err != nil || fresh.Attempts != 1 || fresh.Type != "backup_failed" {
		t.Fatal("future event blocked", fresh, err)
	}
}
