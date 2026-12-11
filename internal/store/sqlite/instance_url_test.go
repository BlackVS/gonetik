package sqlite

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

func TestInstanceURLPersistenceAndConflict(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "instance.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	v, err := s.GetInstanceURL(ctx)
	if err != nil || v.Revision != 0 || v.PublicURL != "" {
		t.Fatalf("default: %+v %v", v, err)
	}
	if err = s.SaveInstanceURL(ctx, "https://Example.COM:443/", 0, "admin"); err != nil {
		t.Fatal(err)
	}
	if err = s.SaveInstanceURL(ctx, "https://stale.example", 0, "admin"); !errors.Is(err, ErrInstanceURLConflict) {
		t.Fatalf("stale: %v", err)
	}
	if err = s.SaveInstanceURL(ctx, "http://invalid.example", 1, "admin"); err == nil {
		t.Fatal("invalid URL accepted")
	}
	var audits int
	if err = s.db.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action='instance.url_saved'`).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("audits %d: %v", audits, err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	v, err = s.GetInstanceURL(ctx)
	if err != nil || v.PublicURL != "https://example.com" || v.Revision != 1 {
		t.Fatalf("reopen: %+v %v", v, err)
	}
	if err = s.SaveInstanceURL(ctx, "", 1, "admin"); err != nil {
		t.Fatal(err)
	}
	v, err = s.GetInstanceURL(ctx)
	if err != nil || v.PublicURL != "" || v.Revision != 2 {
		t.Fatalf("clear: %+v %v", v, err)
	}
}
