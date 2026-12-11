package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	s3copy "github.com/BlackVS/gonetik/internal/storageformat"
)

func TestS3MonitoringPersistenceAndFencing(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "monitor.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { s.Close() }()
	seal := func(int64) ([]byte, error) { return []byte("fixture"), nil }
	id, err := s.SaveS3Destination(ctx, 0, 0, "fixture", "admin", seal)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Truncate(time.Second)
	m, err := s.S3Monitoring(ctx, id)
	if err != nil || m.Enabled || m.Generation != 0 {
		t.Fatal(m, err)
	}
	if _, err = s.ClaimS3Monitor(ctx, "off", at); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("not opt-in", err)
	}
	if err = s.SetS3Monitoring(ctx, id, 1, 0, true, "admin", at); err != nil {
		t.Fatal(err)
	}
	if err = s.SetS3Monitoring(ctx, id, 1, 0, false, "admin", at); !errors.Is(err, ErrS3DestinationConflict) {
		t.Fatal("stale intent", err)
	}
	claim, err := s.ClaimS3Monitor(ctx, "first", at)
	if err != nil || claim.ID != id || claim.Revision != 1 {
		t.Fatal(claim, err)
	}
	if _, err = s.ClaimS3Monitor(ctx, "parallel", at); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("duplicate claim", err)
	}
	result := s3copy.Inspection{StartedAt: at, FinishedAt: at.Add(time.Second), Complete: true, Capacity: "ok", Versions: 2, Bytes: 123, TotalBytes: 123}
	if ok, err := s.CompleteS3Monitor(ctx, claim, result, 1, at.Add(time.Second)); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	m, err = s.S3Monitoring(ctx, id)
	if err != nil || !m.Enabled || m.LastSuccess.TotalBytes != 123 || m.Latest == nil {
		t.Fatal(m, err)
	}
	if _, err = s.ClaimS3Monitor(ctx, "early", at.Add(59*time.Minute)); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("early check", err)
	}
	later := at.Add(61 * time.Minute)
	claim, err = s.ClaimS3Monitor(ctx, "failed", later)
	if err != nil {
		t.Fatal(err)
	}
	partial := s3copy.Inspection{StartedAt: later, FinishedAt: later.Add(time.Second), Failure: "response", Capacity: "unknown", Bytes: 7}
	if ok, err := s.CompleteS3Monitor(ctx, claim, partial, 3, later.Add(time.Second)); err != nil || !ok {
		t.Fatal(ok, err)
	}
	m, err = s.S3Monitoring(ctx, id)
	if err != nil || m.Latest.Complete || m.Attempts != 3 || m.LastSuccess.TotalBytes != 123 {
		t.Fatal(m, err)
	}
	// Disable/re-enable invalidates the former claim even at the same destination revision.
	if err = s.SetS3Monitoring(ctx, id, 1, m.Generation, false, "admin", later); err != nil {
		t.Fatal(err)
	}
	m, _ = s.S3Monitoring(ctx, id)
	if err = s.SetS3Monitoring(ctx, id, 1, m.Generation, true, "admin", later); err != nil {
		t.Fatal(err)
	}
	claim, err = s.ClaimS3Monitor(ctx, "abandoned", later)
	if err != nil {
		t.Fatal(err)
	}
	replacement, err := s.ClaimS3Monitor(ctx, "replacement", later.Add(3*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := s.CompleteS3Monitor(ctx, claim, result, 1, later.Add(3*time.Minute)); err != nil || ok {
		t.Fatal("old lease accepted", ok, err)
	}
	if err = s.ReleaseS3Monitor(ctx, claim); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.S3MonitorClaimCurrent(ctx, replacement, later.Add(3*time.Minute)); err != nil || !ok {
		t.Fatal("old release cleared new lease", ok, err)
	}
	if _, err = s.SaveS3Destination(ctx, id, 1, "edited", "admin", seal); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.CompleteS3Monitor(ctx, replacement, result, 1, later.Add(3*time.Minute)); err != nil || ok {
		t.Fatal("old settings accepted", ok, err)
	}
	m, err = s.S3Monitoring(ctx, id)
	if err != nil || !m.Enabled || m.Latest != nil || m.LastSuccess != nil {
		t.Fatal("settings did not reset observations", m, err)
	}
	fresh, err := s.ClaimS3Monitor(ctx, "new-revision", later)
	if err != nil || fresh.Revision != 2 {
		t.Fatal(fresh, err)
	}
	if err = s.DeleteS3Destination(ctx, id, 2, "admin"); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.CompleteS3Monitor(ctx, fresh, result, 1, later); err != nil || ok {
		t.Fatal("deleted check accepted", ok, err)
	}
	var count int
	if err = s.db.QueryRow(`SELECT count(*) FROM s3_monitoring`).Scan(&count); err != nil || count != 0 {
		t.Fatal("orphan monitor", count, err)
	}
}

func TestS3MonitoringConcurrentClaim(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	at := time.Now()
	id, err := s.SaveS3Destination(ctx, 0, 0, "fixture", "admin", func(int64) ([]byte, error) { return []byte("fixture"), nil })
	if err != nil {
		t.Fatal(err)
	}
	if err = s.SetS3Monitoring(ctx, id, 1, 0, true, "admin", at); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	results := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, err := s.ClaimS3Monitor(ctx, "contender", at); results <- err }()
	}
	wg.Wait()
	close(results)
	claimed := 0
	for err := range results {
		if err == nil {
			claimed++
		} else if !errors.Is(err, sql.ErrNoRows) {
			t.Fatal(err)
		}
	}
	if claimed != 1 {
		t.Fatal("claims", claimed)
	}
}
