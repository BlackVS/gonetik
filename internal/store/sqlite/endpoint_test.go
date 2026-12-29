package sqlite

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
)

func TestEditDeviceEndpointAtomic(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	id, err := s.CreateDevice(ctx, domain.Device{Name: "router", Address: "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	old, err := s.GetDevice(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	stale := old
	stale.InstanceID += "other"
	if err = s.EditDeviceEndpoint(ctx, stale, "192.0.2.2", 2222, "admin"); err == nil {
		t.Fatal("accepted stale instance")
	}
	if _, err = s.db.Exec(`CREATE TRIGGER fail_audit BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT,'audit unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	if err = s.EditDeviceEndpoint(ctx, old, "192.0.2.2", 2222, "admin"); err == nil {
		t.Fatal("ignored audit failure")
	}
	if d, err := s.GetDevice(ctx, id); err != nil || d.Address != old.Address || d.Port != old.Port {
		t.Fatal("edit survived failed audit")
	}
}
