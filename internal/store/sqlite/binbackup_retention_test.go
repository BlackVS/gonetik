package sqlite

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

func seedPrunableBackups(t *testing.T, s *Store, count int) []int64 {
	t.Helper()
	ctx := context.Background()
	dev, err := s.CreateDevice(ctx, domain.Device{Name: "retention", Address: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for i := 0; i < count; i++ {
		id, err := s.InsertBinaryBackup(ctx, domain.BinaryBackup{DeviceID: dev, BlobID: fmt.Sprintf("blob-%d", i), SHA256: "fixture", Reason: "test"}, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	return ids
}

func TestBinaryPruneReturnsOnlyDeletedRows(t *testing.T) {
	s := openTest(t)
	ids := seedPrunableBackups(t, s, 3)
	// A database-side refusal must not authorize deletion of the retained file.
	if _, err := s.db.Exec(fmt.Sprintf(`CREATE TRIGGER retain_fixture BEFORE DELETE ON binary_backups
	 WHEN OLD.id = %d BEGIN SELECT RAISE(IGNORE); END`, ids[1])); err != nil {
		t.Fatal(err)
	}
	got, err := s.PruneBinaryBackups(context.Background(), time.Now().Add(time.Hour), -1)
	if err != nil || len(got) != 2 {
		t.Fatalf("deleted = %v, error = %v", got, err)
	}
	for _, v := range got {
		if v.ID == ids[1] {
			t.Fatal("returned a retained row for blob deletion")
		}
	}
	var remaining int
	if err := s.db.QueryRow(`SELECT count(*) FROM binary_backups WHERE id = ?`, ids[1]).Scan(&remaining); err != nil || remaining != 1 {
		t.Fatalf("retained row = %d, error = %v", remaining, err)
	}
}

func TestBinaryPruneFailureReturnsNoBlobs(t *testing.T) {
	for _, fail := range []string{"statement", "commit"} {
		t.Run(fail, func(t *testing.T) {
			s := openTest(t)
			ids := seedPrunableBackups(t, s, 3)
			var setup string
			if fail == "statement" {
				setup = fmt.Sprintf(`CREATE TRIGGER fail_prune BEFORE DELETE ON binary_backups
				 WHEN OLD.id = %d BEGIN SELECT RAISE(ABORT, 'fixture failure'); END`, ids[1])
			} else {
				setup = fmt.Sprintf(`CREATE TABLE retained_reference (backup_id INTEGER REFERENCES binary_backups(id) DEFERRABLE INITIALLY DEFERRED);
				 INSERT INTO retained_reference VALUES (%d)`, ids[1])
			}
			if _, err := s.db.Exec(setup); err != nil {
				t.Fatal(err)
			}
			got, err := s.PruneBinaryBackups(context.Background(), time.Now().Add(time.Hour), 0)
			if err == nil || len(got) != 0 {
				t.Fatalf("failed deletion authorized blobs: %v, error = %v", got, err)
			}
			var remaining int
			if err := s.db.QueryRow(`SELECT count(*) FROM binary_backups`).Scan(&remaining); err != nil || remaining != 3 {
				t.Fatalf("failed prune left %d rows, error = %v", remaining, err)
			}
		})
	}
}

func TestConcurrentBinaryPrunesReturnEachBlobOnce(t *testing.T) {
	s := openTest(t)
	ids := seedPrunableBackups(t, s, 40)
	const workers = 8
	start := make(chan struct{})
	results := make(chan []PrunedBackup, workers)
	errors := make(chan error, workers)
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			<-start
			got, err := s.PruneBinaryBackups(context.Background(), time.Now().Add(time.Hour), 1)
			results <- got
			errors <- err
		})
	}
	close(start)
	wg.Wait()
	close(results)
	close(errors)
	for err := range errors {
		if err != nil {
			t.Fatal(err)
		}
	}
	seen := map[int64]bool{}
	for result := range results {
		for _, row := range result {
			if seen[row.ID] {
				t.Fatalf("multiple pruners authorized blob %d", row.ID)
			}
			seen[row.ID] = true
		}
	}
	if len(seen) != len(ids)-1 || seen[ids[len(ids)-1]] {
		t.Fatalf("pruned IDs = %v", seen)
	}
}

func TestBinaryPruneKeepsNewestPerDeviceAndCutoff(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	cutoff := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	var expected []int64
	for _, name := range []string{"first", "second"} {
		dev, err := s.CreateDevice(ctx, domain.Device{Name: name, Address: "fixture"})
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 4; i++ {
			id, err := s.InsertBinaryBackup(ctx, domain.BinaryBackup{DeviceID: dev, BlobID: fmt.Sprintf("%s-%d", name, i), SHA256: "fixture", Reason: "test"}, "", nil)
			if err != nil {
				t.Fatal(err)
			}
			at := cutoff.Add(-time.Hour)
			if name == "second" && i == 2 {
				at = cutoff // The boundary itself is not older than the cutoff.
			}
			if _, err := s.db.Exec(`UPDATE binary_backups SET taken_at = ? WHERE id = ?`, at.Format(time.RFC3339), id); err != nil {
				t.Fatal(err)
			}
			if (name == "first" && i < 3) || (name == "second" && i != 2) {
				expected = append(expected, id)
			}
		}
	}
	got, err := s.PruneBinaryBackups(ctx, cutoff, 1)
	if err != nil || len(got) != len(expected) {
		t.Fatalf("deleted = %v, error = %v, want IDs %v", got, err, expected)
	}
	seen := map[int64]bool{}
	for _, v := range got {
		seen[v.ID] = true
	}
	for _, id := range expected {
		if !seen[id] {
			t.Fatalf("missing deleted ID %d in %v", id, got)
		}
	}
	again, err := s.PruneBinaryBackups(ctx, cutoff, 1)
	if err != nil || len(again) != 0 {
		t.Fatalf("repeated prune = %v, error = %v", again, err)
	}
}
