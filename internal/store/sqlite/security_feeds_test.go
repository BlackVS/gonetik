package sqlite

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestSecurityFeedRetainsSnapshotAndFencesLateWorker(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	at := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	claim := func(token string, when time.Time, force bool, want bool) {
		t.Helper()
		ok, err := s.ClaimSecurityFeed(ctx, "nvd", token, when, force)
		if err != nil || ok != want {
			t.Fatalf("claim %s: %v %v", token, ok, err)
		}
	}
	claim("one", at, false, true)
	claim("two", at.Add(time.Second), true, false)
	if err = s.FinishSecurityFeed(ctx, "nvd", "one", at, []byte(`{"records":[]}`), ""); err != nil {
		t.Fatal(err)
	}
	claim("two", at.Add(time.Hour), false, false)
	claim("two", at.Add(time.Hour), true, true)
	if err = s.FinishSecurityFeed(ctx, "nvd", "two", at.Add(time.Hour), nil, "Source refresh failed."); err != nil {
		t.Fatal(err)
	}
	rows, err := s.SecurityFeeds(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || string(rows[0].Snapshot) != `{"records":[]}` || rows[0].LastError == "" {
		t.Fatalf("last good data lost: %+v", rows)
	}
	claim("old", at.Add(2*time.Hour), true, true)
	claim("new", at.Add(2*time.Hour+5*time.Minute), true, true)
	if err = s.FinishSecurityFeed(ctx, "nvd", "old", at, []byte(`{}`), ""); err == nil {
		t.Fatal("late worker overwrote replacement")
	}
}
