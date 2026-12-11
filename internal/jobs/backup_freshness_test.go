package jobs

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

type failedExportSession struct{ fakeSession }

func (*failedExportSession) Export(context.Context, bool) (string, error) {
	return "", errors.New("export failed")
}

func TestBackupFreshness(t *testing.T) {
	for _, scheduled := range []bool{false, true} {
		name := "manual"
		if scheduled {
			name = "scheduled"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			path := filepath.Join(t.TempDir(), "backup.db")
			st, err := sqlite.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { st.Close() })
			db, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			fs := &fakeSession{export: exportV1, version: "7.23.1"}
			dialer := &fakeDialer{session: fs}
			e := New(st, dialer, nil, slog.New(slog.DiscardHandler), 1)
			id, err := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
			if err != nil {
				t.Fatal(err)
			}
			dev, err := st.GetDevice(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			run := func() error {
				if scheduled {
					_, err := configBackupTask(ctx, e, domain.JobRun{DeviceID: id})
					return err
				}
				_, err := e.BackupDevice(ctx, dev, false, domain.ReasonManual, 0)
				return err
			}
			if err := run(); err != nil {
				t.Fatal(err)
			}
			snaps, err := st.ListSnapshots(ctx, id, 0)
			if err != nil || len(snaps) != 1 {
				t.Fatalf("first capture: %v %v", snaps, err)
			}
			first := snaps[0]
			if first.CheckedAt.IsZero() || !first.CheckedAt.Equal(first.TakenAt) {
				t.Fatalf("initial timestamps: %+v", first)
			}
			old := time.Now().UTC().Add(-8 * 24 * time.Hour).Truncate(time.Second)
			if _, err := db.Exec(`UPDATE config_snapshots SET taken_at = ?, checked_at = ?`, old.Format(time.RFC3339), old.Format(time.RFC3339)); err != nil {
				t.Fatal(err)
			}
			before := time.Now().UTC().Truncate(time.Second)
			if err := run(); err != nil {
				t.Fatal(err)
			}
			snaps, err = st.ListSnapshots(ctx, id, 0)
			if err != nil || len(snaps) != 1 {
				t.Fatalf("unchanged capture: %v %v", snaps, err)
			}
			checked := snaps[0]
			if checked.ID != first.ID || !checked.TakenAt.Equal(old) || checked.CheckedAt.Before(before) {
				t.Fatalf("check must refresh without rewriting revision: %+v", checked)
			}
			dash, err := st.DashboardStats(ctx)
			if err != nil || dash.BackupAge.Fresh24h != 1 || dash.BackupAge.Older != 0 {
				t.Fatalf("dashboard: %+v %v", dash.BackupAge, err)
			}
			// A reachable router whose export fails must not refresh the check.
			if _, err := db.Exec(`UPDATE config_snapshots SET checked_at = ?`, old.Format(time.RFC3339)); err != nil {
				t.Fatal(err)
			}
			dialer.session = &failedExportSession{}
			if err := run(); err == nil {
				t.Fatal("expected export failure")
			}
			dialer.fails = true
			if err := run(); err == nil {
				t.Fatal("expected dial failure")
			}
			failed, err := st.GetSnapshotMeta(ctx, first.ID)
			if err != nil || !failed.CheckedAt.Equal(old) {
				t.Fatalf("failed check advanced freshness: %+v %v", failed, err)
			}
			dialer.fails, dialer.session = false, fs
			if _, err := db.Exec(`CREATE TRIGGER reject_check BEFORE UPDATE OF checked_at ON config_snapshots BEGIN SELECT RAISE(ABORT, 'check write failed'); END`); err != nil {
				t.Fatal(err)
			}
			if err := run(); err == nil {
				t.Fatal("check persistence failure was reported as success")
			}
			if _, err := db.Exec(`DROP TRIGGER reject_check`); err != nil {
				t.Fatal(err)
			}
			if err := run(); err != nil {
				t.Fatal(err)
			}
			if err := st.Close(); err != nil {
				t.Fatal(err)
			}
			st, err = sqlite.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			persisted, err := st.GetSnapshotMeta(ctx, first.ID)
			if err != nil || persisted.CheckedAt.Before(before) || !persisted.TakenAt.Equal(old) {
				t.Fatalf("reopen: %+v %v", persisted, err)
			}
			e.Store = st
			fs.export = exportV2
			if err := run(); err != nil {
				t.Fatal(err)
			}
			snaps, err = st.ListSnapshots(ctx, id, 0)
			if err != nil || len(snaps) != 2 || !snaps[0].CheckedAt.Equal(snaps[0].TakenAt) {
				t.Fatalf("changed capture: %v %v", snaps, err)
			}
		})
	}
}
