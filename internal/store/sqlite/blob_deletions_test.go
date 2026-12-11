package sqlite

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

func TestBlobDeletionIntentCommitsWithPrune(t *testing.T) {
	s := openTest(t)
	seedPrunableBackups(t, s, 2)
	if _, err := s.db.Exec(`CREATE TRIGGER fail_intent BEFORE INSERT ON binary_blob_deletions BEGIN SELECT RAISE(ABORT, 'fixture'); END`); err != nil {
		t.Fatal(err)
	}
	victims, err := s.PruneBinaryBackups(context.Background(), time.Now().Add(time.Hour), 0)
	if err == nil || len(victims) != 0 {
		t.Fatalf("failed intent returned victims %v, error %v", victims, err)
	}
	var count int
	if err := s.db.QueryRow(`SELECT count(*) FROM binary_backups`).Scan(&count); err != nil || count != 2 {
		t.Fatalf("rollback left %d backups, error %v", count, err)
	}
}

func TestBlobDeletionRetrySurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "retry.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	ctx := context.Background()
	seedPrunableBackups(t, s, 1)
	if _, err := s.PruneBinaryBackups(ctx, time.Now().Add(time.Hour), 0); err != nil {
		t.Fatal(err)
	}
	failed := errors.New("fixture deletion failure")
	if done, err := s.DeletePrunedBlob(ctx, "blob-0", func(string) error { return failed }); done || !errors.Is(err, failed) {
		t.Fatalf("failure: done %v, error %v", done, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ids, err := s.PendingBlobDeletions(ctx, "")
	if err != nil || len(ids) != 1 || ids[0] != "blob-0" {
		t.Fatalf("restart lost intent: %v, error %v", ids, err)
	}
	var calls atomic.Int32
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			_, err := s.DeletePrunedBlob(ctx, ids[0], func(string) error { calls.Add(1); return nil })
			if err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("concurrent removals = %d", calls.Load())
	}
	ids, err = s.PendingBlobDeletions(ctx, "")
	if err != nil || len(ids) != 0 {
		t.Fatalf("completed intent remains: %v, error %v", ids, err)
	}
}

func TestBlobDeletionProtectsSharedFile(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	ids := seedPrunableBackups(t, s, 1)
	meta, _, _, err := s.GetBinaryBackup(ctx, ids[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.InsertBinaryBackup(ctx, domain.BinaryBackup{DeviceID: meta.DeviceID, BlobID: meta.BlobID, SHA256: "fixture", Reason: "test"}, "", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PruneBinaryBackups(ctx, time.Now().Add(time.Hour), 1); err != nil {
		t.Fatal(err)
	}
	called := false
	if done, err := s.DeletePrunedBlob(ctx, meta.BlobID, func(string) error { called = true; return nil }); err != nil || done || called {
		t.Fatalf("shared file removal: done %v, called %v, error %v", done, called, err)
	}
	if _, err := s.PruneBinaryBackups(ctx, time.Now().Add(time.Hour), 0); err != nil {
		t.Fatal(err)
	}
	if done, err := s.DeletePrunedBlob(ctx, meta.BlobID, func(string) error { called = true; return nil }); err != nil || !done || !called {
		t.Fatalf("unreferenced file removal: done %v, called %v, error %v", done, called, err)
	}
}

func TestBlobDeletionCommitFailureRetainsIntent(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	seedPrunableBackups(t, s, 1)
	if _, err := s.PruneBinaryBackups(ctx, time.Now().Add(time.Hour), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`CREATE TABLE deletion_guard (blob_id TEXT REFERENCES binary_blob_deletions(blob_id) DEFERRABLE INITIALLY DEFERRED);
	 INSERT INTO deletion_guard VALUES ('blob-0')`); err != nil {
		t.Fatal(err)
	}
	called := false
	done, err := s.DeletePrunedBlob(ctx, "blob-0", func(string) error { called = true; return nil })
	if err == nil || done || !called {
		t.Fatalf("commit failure: done %v, called %v, error %v", done, called, err)
	}
	ids, err := s.PendingBlobDeletions(ctx, "")
	if err != nil || len(ids) != 1 {
		t.Fatalf("commit failure lost intent: %v, error %v", ids, err)
	}
	if _, err := s.db.Exec(`DELETE FROM deletion_guard`); err != nil {
		t.Fatal(err)
	}
	if done, err := s.DeletePrunedBlob(ctx, "blob-0", func(string) error { return nil }); err != nil || !done {
		t.Fatalf("retry: done %v, error %v", done, err)
	}
}

func TestBlobDeletionCancellationKeepsWriteLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cancel.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	other, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if _, err := other.db.Exec(`PRAGMA busy_timeout = 0`); err != nil {
		t.Fatal(err)
	}
	seedPrunableBackups(t, s, 1)
	if _, err := s.PruneBinaryBackups(context.Background(), time.Now().Add(time.Hour), 0); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done, err := s.DeletePrunedBlob(ctx, "blob-0", func(string) error {
		cancel()
		// The original transaction must still own the only connection, even
		// after database/sql has had time to observe cancellation.
		wait, stop := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer stop()
		c, err := s.db.Conn(wait)
		if err == nil {
			c.Close()
			return errors.New("cancellation released the transaction during removal")
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		// A separate connection must not insert a new reference mid-removal.
		if _, err := other.db.Exec(`INSERT INTO binary_blob_deletions(blob_id) VALUES ('other')`); err == nil {
			return errors.New("second connection wrote during file removal")
		}
		return nil
	})
	if err != nil || !done {
		t.Fatalf("cancel during removal: done %v, error %v", done, err)
	}
	if _, err := other.db.Exec(`INSERT INTO binary_blob_deletions(blob_id) VALUES ('other')`); err != nil {
		t.Fatalf("write lock survived completed removal: %v", err)
	}
}
