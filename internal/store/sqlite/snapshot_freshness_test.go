package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

func TestSnapshotCheckMigration(t *testing.T) {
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
	for _, file := range files {
		if file.Name() >= "0018_snapshot_checked_at.sql" {
			continue
		}
		body, err := migrations.ReadFile("migrations/" + file.Name())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(string(body)); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`INSERT INTO schema_migrations VALUES (?, ?)`, strings.TrimSuffix(file.Name(), ".sql"), now()); err != nil {
			t.Fatal(err)
		}
	}
	old := "2026-01-01T00:00:00Z"
	if _, err := db.Exec(`INSERT INTO devices (id, name, address, created_at, updated_at) VALUES (1, 'r1', 'x', ?, ?)`, old, old); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO config_snapshots (device_id, taken_at, canon_sha256, raw_zstd, canon_zstd, os_version, changed, reason) VALUES (1, ?, 'hash', X'01', X'02', '7', 0, 'manual')`, old); err != nil {
		t.Fatal(err)
	}
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	snap, err := st.GetSnapshotMeta(context.Background(), 1)
	if err != nil || snap.TakenAt.Format(time.RFC3339) != old || !snap.CheckedAt.Equal(snap.TakenAt) {
		t.Fatalf("legacy timestamp: %+v %v", snap, err)
	}
	if err := st.MarkSnapshotChecked(context.Background(), snap.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.migrate(); err != nil {
		t.Fatal(err)
	}
	snap, err = st.GetSnapshotMeta(context.Background(), 1)
	if err != nil || !snap.CheckedAt.After(snap.TakenAt) {
		t.Fatalf("migration repeated backfill: %+v %v", snap, err)
	}
}

func TestDashboardConfigCheckAge(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	for i, age := range []time.Duration{time.Hour, 48 * time.Hour, 8 * 24 * time.Hour} {
		id, err := st.CreateDevice(ctx, domain.Device{Name: string(rune('a' + i)), Address: "x"})
		if err != nil {
			t.Fatal(err)
		}
		sid, err := st.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: id, SHA256: "hash", Reason: domain.ReasonManual}, []byte{1}, []byte{2})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.db.Exec(`UPDATE config_snapshots SET taken_at = '2020-01-01T00:00:00Z', checked_at = ? WHERE id = ?`, time.Now().UTC().Add(-age).Format(time.RFC3339), sid); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"never", "binary-only"} {
		id, err := st.CreateDevice(ctx, domain.Device{Name: name, Address: "x"})
		if err != nil {
			t.Fatal(err)
		}
		if name == "binary-only" {
			if _, err := st.InsertBinaryBackup(ctx, domain.BinaryBackup{DeviceID: id, BlobID: "test", SHA256: "hash", Reason: "manual"}, "test", nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	dash, err := st.DashboardStats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if age := dash.BackupAge; age.Fresh24h != 1 || age.Fresh72h != 1 || age.Older != 1 || age.Never != 2 {
		t.Fatalf("buckets must use config check time: %+v", age)
	}
	if err := st.MarkSnapshotChecked(ctx, 999); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing snapshot: %v", err)
	}
}
