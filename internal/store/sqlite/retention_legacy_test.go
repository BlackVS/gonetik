package sqlite

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestLegacyPruningRejectsCalendarSelection(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	calendarFixture(t, s)
	// Simulate a cycle that saw legacy before an operator selected calendar.
	// Each legacy deletion entry point must independently recheck current mode.
	cutoff := time.Now().AddDate(1, 0, 0)
	if n, err := s.PruneSnapshots(ctx, cutoff, cutoff); !errors.Is(err, ErrCalendarRetentionSelected) || n != 0 {
		t.Fatalf("text: %d %v", n, err)
	}
	if rows, err := s.PruneBinaryBackups(ctx, cutoff, 0); !errors.Is(err, ErrCalendarRetentionSelected) || len(rows) != 0 {
		t.Fatalf("binary: %v %v", rows, err)
	}
	for table, want := range map[string]int{"config_snapshots": 24, "binary_backups": 12, "binary_blob_deletions": 0} {
		var n int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&n); err != nil || n != want {
			t.Fatalf("%s: %d %v", table, n, err)
		}
	}
	if _, err := s.SelectLegacyRetention(ctx, 1, "operator"); err != nil {
		t.Fatal(err)
	}
	if n, err := s.PruneSnapshots(ctx, cutoff, cutoff); err != nil || n != 20 {
		t.Fatalf("legacy text: %d %v", n, err)
	}
	if rows, err := s.PruneBinaryBackups(ctx, cutoff, 1); err != nil || len(rows) != 10 {
		t.Fatalf("legacy binary: %v %v", rows, err)
	}
}

func TestLegacyPruningRejectsInvalidSelection(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	calendarFixture(t, s)
	if _, err := s.db.Exec(`UPDATE retention_selection SET timezone='Local'`); err != nil {
		t.Fatal(err)
	}
	cutoff := time.Now().AddDate(1, 0, 0)
	if n, err := s.PruneSnapshots(ctx, cutoff, cutoff); err == nil || n != 0 {
		t.Fatalf("text: %d %v", n, err)
	}
	if rows, err := s.PruneBinaryBackups(ctx, cutoff, 0); err == nil || len(rows) != 0 {
		t.Fatalf("binary: %v %v", rows, err)
	}
}
