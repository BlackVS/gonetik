package sqlite

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestMaintenanceHoldPersistenceAndOwnership(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "gonetik.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	h, err := s.GetMaintenanceHold(ctx)
	if err != nil || h.Held {
		t.Fatal(h, err)
	}
	if err = s.SetMaintenanceHold(ctx, true, "test"); err == nil {
		t.Fatal("shared owner changed hold")
	}
	short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	if other, err := OpenForMaintenance(short, path); err == nil {
		other.Close()
		t.Fatal("active owner bypassed")
	}
	s.Close()
	for _, held := range []bool{true, true, false} {
		s, err = OpenForMaintenance(ctx, path)
		if err != nil {
			t.Fatal(err)
		}
		if err = s.SetMaintenanceHold(ctx, held, "operator"); err != nil {
			t.Fatal(err)
		}
		s.Close()
		s, err = Open(path)
		if err != nil {
			t.Fatal(err)
		}
		h, err = s.GetMaintenanceHold(ctx)
		if err != nil || h.Held != held {
			t.Fatal(h, err)
		}
		s.Close()
	}
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	audits, err := s.ListAudit(ctx, AuditFilter{Action: "maintenance.changed"})
	if err != nil || len(audits) != 2 {
		t.Fatal(audits, err)
	}
	if _, err = s.db.Exec(`DELETE FROM maintenance_hold`); err != nil {
		t.Fatal(err)
	}
	if _, err = s.GetMaintenanceHold(ctx); err == nil {
		t.Fatal("missing hold accepted")
	}
	s.Close()
	if err = os.WriteFile(filepath.Join(filepath.Dir(path), "master.key.rotating"), []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if s, err = OpenForMaintenance(ctx, path); err == nil {
		s.Close()
		t.Fatal("rotation bypassed")
	}
}
