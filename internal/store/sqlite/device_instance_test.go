package sqlite

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
)

func TestDeviceInstanceMigrationAndReplacement(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "old.db")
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
		if file.Name() >= "0016_device_instance.sql" {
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
	if _, err := db.Exec(`INSERT INTO devices (id, name, address, created_at, updated_at) VALUES (1, 'r1', 'x', ?, ?)`, now(), now()); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	original, err := s.GetDevice(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(original.InstanceID) != 32 {
		t.Fatalf("legacy device not assigned identity: %+v", original)
	}
	if err := s.migrate(); err != nil {
		t.Fatal(err)
	}
	if err := s.SetDeviceAddress(ctx, 1, "new", 2222); err != nil {
		t.Fatal(err)
	}
	again, err := s.DeviceByName(ctx, "r1")
	if err != nil {
		t.Fatal(err)
	}
	if again.InstanceID != original.InstanceID {
		t.Fatal("migration or address update changed identity")
	}
	if err := s.DeleteDevice(ctx, 1); err != nil {
		t.Fatal(err)
	}
	id, err := s.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x", InstanceID: original.InstanceID})
	if err != nil {
		t.Fatal(err)
	}
	replacement, err := s.GetDevice(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if id != 1 {
		t.Fatalf("test did not reproduce numeric ID reuse: %d", id)
	}
	if len(replacement.InstanceID) != 32 || replacement.InstanceID == original.InstanceID {
		t.Fatal("replacement inherited identity")
	}
	// Older binaries omit the new column; the database still assigns identity.
	if _, err := s.db.Exec(`INSERT INTO devices (name,address,created_at,updated_at) VALUES ('old-client','x',?,?)`, now(), now()); err != nil {
		t.Fatal(err)
	}
	older, err := s.DeviceByName(ctx, "old-client")
	if err != nil {
		t.Fatal(err)
	}
	if len(older.InstanceID) != 32 || older.InstanceID == replacement.InstanceID {
		t.Fatal("old-client insert lacks fresh identity")
	}
	listed, err := s.ListDevices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 2 {
		t.Fatal("unexpected inventory")
	}
	for _, device := range listed {
		if len(device.InstanceID) != 32 {
			t.Fatal("list lost identity")
		}
	}
}
