package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/retention"
)

func calendarFixture(t *testing.T, s *Store) int64 {
	t.Helper()
	ctx := context.Background()
	var first int64
	for n := 0; n < 2; n++ {
		dev, err := s.CreateDevice(ctx, domain.Device{Name: fmt.Sprintf("router%d", n), Address: "example.invalid"})
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 6; i++ {
			for _, sensitive := range []bool{false, true} {
				id, err := s.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: dev, Sensitive: sensitive}, []byte("raw"), []byte("canon"))
				if err != nil {
					t.Fatal(err)
				}
				if first == 0 {
					first = id
				}
				at := time.Date(2026, 1, 1+i*7, 0, 0, 0, 0, time.UTC).Format(time.RFC3339)
				if _, err := s.db.Exec(`UPDATE config_snapshots SET taken_at=? WHERE id=?`, at, id); err != nil {
					t.Fatal(err)
				}
			}
			id, err := s.InsertBinaryBackup(ctx, domain.BinaryBackup{DeviceID: dev, BlobID: fmt.Sprintf("blob-%d-%d", n, i)}, "ref", []byte("sealed"))
			if err != nil {
				t.Fatal(err)
			}
			at := time.Date(2026, 1, 1+i*7, 0, 0, 0, 0, time.UTC).Format(time.RFC3339)
			if _, err := s.db.Exec(`UPDATE binary_backups SET taken_at=? WHERE id=?`, at, id); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := s.SaveRetentionDraft(ctx, retention.Policy{KeepLast: 1, Weekly: 1, Timezone: "UTC"}, 0, "operator"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SelectRetentionDraft(ctx, 1, 0, "operator"); err != nil {
		t.Fatal(err)
	}
	return first
}

func TestCalendarPrunePreviewParity(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	first := calendarFixture(t, s)
	selected, err := s.GetRetentionSelection(ctx)
	if err != nil {
		t.Fatal(err)
	}
	stale, err := s.PreviewRetention(ctx, selected.Policy)
	if err != nil {
		t.Fatal(err)
	}
	if stale[len(stale)-1].Keep {
		t.Fatal("fixture expected removable history")
	}
	// A reference and new backup saved after preview must be seen by cleanup.
	sn, err := s.GetSnapshotMeta(ctx, first)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := s.CreateChangePlan(ctx, domain.ChangePlan{Title: "protect", Script: "x"}, []int64{sn.DeviceID})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetChangePlanDeviceResult(ctx, plan, sn.DeviceID, domain.ChangeDevApplied, first, 0, "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: sn.DeviceID}, []byte("new"), []byte("new")); err != nil {
		t.Fatal(err)
	}
	fresh, err := s.PreviewRetention(ctx, selected.Policy)
	if err != nil {
		t.Fatal(err)
	}
	want := CalendarPruneResult{}
	for _, d := range fresh {
		if !d.Keep {
			if d.Artifact.Kind == retention.Text {
				want.Text++
			} else {
				want.Binary++
			}
		}
	}
	got, err := s.PruneCalendarRetention(ctx, 1)
	if err != nil || got != want {
		t.Fatalf("got %+v want %+v: %v", got, want, err)
	}
	for _, d := range fresh {
		var err error
		if d.Artifact.Kind == retention.Text {
			_, err = s.GetSnapshotMeta(ctx, d.Artifact.ID)
		} else {
			_, _, _, err = s.GetBinaryBackup(ctx, d.Artifact.ID)
		}
		if d.Keep && err != nil || !d.Keep && !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("decision %+v: %v", d, err)
		}
	}
	pending, err := s.PendingBlobDeletions(ctx, "")
	if err != nil || int64(len(pending)) != want.Binary {
		t.Fatalf("intents %v: %v", pending, err)
	}
	if got, err := s.PruneCalendarRetention(ctx, 1); err != nil || got != (CalendarPruneResult{}) {
		t.Fatalf("repeat %+v %v", got, err)
	}
}

func TestCalendarPruneFailsClosed(t *testing.T) {
	for _, fault := range []string{"selection", "timestamp", "mode", "reference", "text_delete", "intent", "commit"} {
		t.Run(fault, func(t *testing.T) {
			s := openTest(t)
			ctx := context.Background()
			calendarFixture(t, s)
			var query string
			switch fault {
			case "selection":
				query = `UPDATE retention_selection SET timezone='Local'`
			case "timestamp":
				query = `UPDATE config_snapshots SET taken_at='invalid' WHERE id=1`
			case "mode":
				query = `UPDATE config_snapshots SET sensitive=2 WHERE id=1`
			case "reference":
				query = `SELECT 1`
			case "text_delete":
				query = `CREATE TRIGGER reject_prune BEFORE DELETE ON config_snapshots BEGIN SELECT RAISE(ABORT,'test failure'); END`
			case "intent":
				query = `CREATE TRIGGER reject_intent BEFORE INSERT ON binary_blob_deletions BEGIN SELECT RAISE(ABORT,'test failure'); END`
			case "commit":
				query = `CREATE TABLE commit_guard (id INTEGER REFERENCES devices(id) DEFERRABLE INITIALLY DEFERRED); CREATE TRIGGER reject_commit AFTER DELETE ON config_snapshots BEGIN INSERT INTO commit_guard VALUES (-1); END`
			}
			if _, err := s.db.Exec(query); err != nil {
				t.Fatal(err)
			}
			if fault == "reference" {
				plan, err := s.CreateChangePlan(ctx, domain.ChangePlan{Title: "invalid", Script: "x"}, []int64{1})
				if err != nil {
					t.Fatal(err)
				}
				if err := s.SetChangePlanDeviceResult(ctx, plan, 1, domain.ChangeDevApplied, 99999, 0, "", ""); err != nil {
					t.Fatal(err)
				}
			}
			got, err := s.PruneCalendarRetention(ctx, 1)
			if err == nil || got != (CalendarPruneResult{}) {
				t.Fatalf("accepted fault: %+v %v", got, err)
			}
			for table, want := range map[string]int{"config_snapshots": 24, "binary_backups": 12, "binary_blob_deletions": 0} {
				var n int
				if err := s.db.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&n); err != nil || n != want {
					t.Fatalf("%s %d want %d: %v", table, n, want, err)
				}
			}
		})
	}
}

func TestCalendarPruneSelectionAndConcurrency(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "prune.db")
	a, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if _, err := a.PruneCalendarRetention(ctx, 0); !errors.Is(err, ErrRetentionSelectionConflict) {
		t.Fatal(err)
	}
	calendarFixture(t, a)
	if _, err := a.PruneCalendarRetention(ctx, 2); !errors.Is(err, ErrRetentionSelectionConflict) {
		t.Fatal(err)
	}
	if _, err := a.SelectLegacyRetention(ctx, 1, "operator"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.PruneCalendarRetention(ctx, 2); !errors.Is(err, ErrRetentionSelectionConflict) {
		t.Fatal(err)
	}
	if _, err := a.SaveRetentionDraft(ctx, retention.Policy{Timezone: "UTC"}, 1, "operator"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.SelectRetentionDraft(ctx, 2, 2, "operator"); err != nil {
		t.Fatal(err)
	}
	if got, err := a.PruneCalendarRetention(ctx, 3); err != nil || got != (CalendarPruneResult{}) {
		t.Fatalf("keep all %+v %v", got, err)
	}
	if _, err := a.SaveRetentionDraft(ctx, retention.Policy{KeepLast: 1, Timezone: "UTC"}, 2, "operator"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.SelectRetentionDraft(ctx, 3, 3, "operator"); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	results := make([]CalendarPruneResult, 2)
	errs := make([]error, 2)
	for i, s := range []*Store{a, b} {
		wg.Add(1)
		go func(i int, s *Store) {
			defer wg.Done()
			<-start
			results[i], errs[i] = s.PruneCalendarRetention(ctx, 4)
		}(i, s)
	}
	close(start)
	wg.Wait()
	if errs[0] != nil || errs[1] != nil {
		t.Fatal(errs)
	}
	if results[0].Text+results[1].Text != 20 || results[0].Binary+results[1].Binary != 10 {
		t.Fatalf("double/lost removals: %+v", results)
	}
}
