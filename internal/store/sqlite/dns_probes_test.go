package sqlite

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
)

func TestDNSProbesLifecycle(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "probes.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	dev, err := s.GetDevice(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if s.SaveDNSProbes(ctx, id, "old", "admin", []string{"other.test"}) == nil {
		t.Fatal("accepted stale device")
	}
	if err = s.SaveDNSProbes(ctx, id, dev.InstanceID, "admin", []string{"inside.test"}); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if raw, err := s.DNSProbes(ctx, id); err != nil || raw != "inside.test" {
		t.Fatal(raw, err)
	}
	if err = s.DeleteDevice(ctx, id); err != nil {
		t.Fatal(err)
	}
	if raw, err := s.DNSProbes(ctx, id); err != nil || raw != "" {
		t.Fatal(raw, err)
	}
}
