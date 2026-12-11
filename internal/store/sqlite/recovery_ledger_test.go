package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func recoveryGuard(t *testing.T, s *Store) (context.Context, func()) {
	t.Helper()
	ctx, release, e := s.AcquireRecovery(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	return ctx, release
}
func recoveryOK(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func recoveryConflict(t *testing.T, e error) {
	t.Helper()
	if !errors.Is(e, ErrRecoveryConflict) {
		t.Fatalf("expected conflict, got %v", e)
	}
}
func recoveryFixture(t *testing.T, s *Store, ctx context.Context) (string, string, RecoveryPreparation) {
	t.Helper()
	id, e := s.CreateRecoveryOperation(ctx)
	recoveryOK(t, e)
	file, e := s.ReserveRecoveryFile(ctx, id, 1)
	recoveryOK(t, e)
	recoveryOK(t, s.StageRecoveryFile(ctx, id, 1, file, 123, strings.Repeat("a", 64)))
	return id, file, RecoveryPreparation{IntentDigest: strings.Repeat("b", 64), ArchiveDigest: strings.Repeat("c", 64), PreviewDigest: strings.Repeat("d", 64), ArchiveBytes: 456}
}

func TestRecoveryLedgerVisibilityAndProtection(t *testing.T) {
	s := openTest(t)
	ctx, release := recoveryGuard(t, s)
	defer release()
	id, file, p := recoveryFixture(t, s, ctx)
	visible, e := s.RecoveryCommittedIDs(ctx, "", 100)
	recoveryOK(t, e)
	if len(visible) != 0 {
		t.Fatal("preparing visible")
	}
	recoveryOK(t, s.PrepareRecoveryOperation(ctx, id, 1, p))
	visible, e = s.RecoveryCommittedIDs(ctx, "", 100)
	recoveryOK(t, e)
	if len(visible) != 0 {
		t.Fatal("prepared visible")
	}
	recoveryConflict(t, s.CommitRecoveryOperation(ctx, id, 1, p.PreviewDigest))
	recoveryConflict(t, s.CommitRecoveryOperation(ctx, id, 2, strings.Repeat("e", 64)))
	recoveryOK(t, s.CommitRecoveryOperation(ctx, id, 2, p.PreviewDigest))
	visible, e = s.RecoveryCommittedIDs(ctx, "", 100)
	recoveryOK(t, e)
	if len(visible) != 1 || visible[0] != id {
		t.Fatal("committed missing")
	}
	recoveryConflict(t, s.AcknowledgeRecoveryRemoval(ctx, id, 3, file))
	recoveryConflict(t, s.StartRecoveryCleanup(ctx, id, 3, "failed"))
	recoveryConflict(t, s.StartRecoveryCleanup(ctx, id, 3, "deleted"))
	recoveryOK(t, s.SetRecoveryProtection(ctx, id, 3, false))
	recoveryConflict(t, s.StartRecoveryCleanup(ctx, id, 3, "deleted"))
	recoveryOK(t, s.StartRecoveryCleanup(ctx, id, 4, "deleted"))
	visible, e = s.RecoveryCommittedIDs(ctx, "", 100)
	recoveryOK(t, e)
	if len(visible) != 0 {
		t.Fatal("deleting still visible")
	}
	recoveryConflict(t, s.FinishRecoveryCleanup(ctx, id, 5))
	recoveryOK(t, s.AcknowledgeRecoveryRemoval(ctx, id, 5, file))
	recoveryOK(t, s.AcknowledgeRecoveryRemoval(ctx, id, 5, file))
	recoveryOK(t, s.FinishRecoveryCleanup(ctx, id, 5))
	r, e := s.RecoveryOperation(ctx, id)
	recoveryOK(t, e)
	if r.State != "deleted" || r.Revision != 6 {
		t.Fatal(r)
	}
	files, e := s.RecoveryFiles(ctx, id, "", 100)
	recoveryOK(t, e)
	if len(files) != 1 || files[0].State != "removed" {
		t.Fatal("ownership lost")
	}
	if _, e = s.db.Exec(`DELETE FROM recovery_files WHERE blob_id=?`, file); e == nil {
		t.Fatal("reservation could be reused")
	}
	if _, e = s.db.Exec(`DELETE FROM recovery_operations WHERE id=?`, id); e == nil {
		t.Fatal("tombstone removed")
	}
}

func TestRecoveryLedgerStagingAndGenerations(t *testing.T) {
	s := openTest(t)
	ctx, release := recoveryGuard(t, s)
	defer release()
	id, e := s.CreateRecoveryOperation(ctx)
	recoveryOK(t, e)
	p := RecoveryPreparation{IntentDigest: strings.Repeat("b", 64), ArchiveDigest: strings.Repeat("c", 64), PreviewDigest: strings.Repeat("d", 64), ArchiveBytes: 456}
	recoveryConflict(t, s.PrepareRecoveryOperation(ctx, id, 1, p))
	f, e := s.ReserveRecoveryFile(ctx, id, 1)
	recoveryOK(t, e)
	recoveryConflict(t, s.PrepareRecoveryOperation(ctx, id, 1, p))
	other, otherFile, _ := recoveryFixture(t, s, ctx)
	recoveryConflict(t, s.StageRecoveryFile(ctx, id, 1, otherFile, 1, strings.Repeat("a", 64)))
	recoveryOK(t, s.StageRecoveryFile(ctx, id, 1, f, 1, strings.Repeat("a", 64)))
	recoveryConflict(t, s.StageRecoveryFile(ctx, id, 1, f, 2, strings.Repeat("e", 64)))
	recoveryOK(t, s.PrepareRecoveryOperation(ctx, id, 1, p))
	if e = s.PrepareRecoveryOperation(ctx, other, 1, p); !errors.Is(e, ErrRecoveryDuplicate) {
		t.Fatal(e)
	}
	recoveryOK(t, s.StartRecoveryCleanup(ctx, id, 2, "cancelled"))
	recoveryOK(t, s.AcknowledgeRecoveryRemoval(ctx, id, 3, f))
	recoveryOK(t, s.FinishRecoveryCleanup(ctx, id, 3))
	if e = s.PrepareRecoveryOperation(ctx, other, 1, p); !errors.Is(e, ErrRecoveryDuplicate) {
		t.Fatal("silently resurrected intent")
	}
	p.PreviousID = id
	recoveryOK(t, s.PrepareRecoveryOperation(ctx, other, 1, p))
	r, e := s.RecoveryOperation(ctx, other)
	recoveryOK(t, e)
	if r.Generation != 2 {
		t.Fatal("generation not advanced")
	}
	if _, e = s.db.Exec(`UPDATE recovery_files SET operation_id=? WHERE blob_id=?`, id, otherFile); e == nil {
		t.Fatal("ownership changed")
	}
}

func TestRecoveryLedgerOwnershipDurabilityAndReopen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "gonetik.db")
	s, e := Open(path)
	recoveryOK(t, e)
	if _, e = s.CreateRecoveryOperation(context.Background()); !errors.Is(e, ErrRecoveryConflict) {
		t.Fatal("unguarded write")
	}
	ctx, release := recoveryGuard(t, s)
	id, file, _ := recoveryFixture(t, s, ctx)
	var mode int
	recoveryOK(t, s.db.QueryRow("PRAGMA synchronous").Scan(&mode))
	if mode != 2 {
		t.Fatal("not FULL")
	}
	namespace, e := s.RecoveryNamespace(ctx)
	recoveryOK(t, e)
	peer, e := Open(path)
	recoveryOK(t, e)
	if _, e = peer.CreateRecoveryOperation(ctx); !errors.Is(e, ErrRecoveryConflict) {
		t.Fatal("foreign guard accepted")
	}
	short, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, r, e := peer.AcquireRecovery(short); e == nil {
		r()
		t.Fatal("two recovery owners admitted")
	}
	recoveryOK(t, peer.Close())
	recoveryOK(t, s.StartRecoveryCleanup(ctx, id, 1, "failed"))
	release()
	if _, e = s.CreateRecoveryOperation(ctx); !errors.Is(e, ErrRecoveryConflict) {
		t.Fatal("released guard accepted")
	}
	recoveryOK(t, s.Close())
	s, e = Open(path)
	recoveryOK(t, e)
	defer s.Close()
	ctx, release = recoveryGuard(t, s)
	defer release()
	ns, e := s.RecoveryNamespace(ctx)
	recoveryOK(t, e)
	if ns != namespace {
		t.Fatal("namespace changed")
	}
	r, e := s.RecoveryOperation(ctx, id)
	recoveryOK(t, e)
	if r.State != "cleaning" {
		t.Fatal("cleanup lost")
	}
	recoveryOK(t, s.AcknowledgeRecoveryRemoval(ctx, id, 2, file))
	recoveryOK(t, s.FinishRecoveryCleanup(ctx, id, 2))
	forced := errors.New("forced rollback")
	e = s.recoveryTx(ctx, func(tx *sql.Tx) error {
		_, e := tx.ExecContext(ctx, `UPDATE recovery_operations SET protected=0 WHERE id=?`, id)
		if e != nil {
			return e
		}
		return forced
	})
	if !errors.Is(e, forced) {
		t.Fatal(e)
	}
	r, e = s.RecoveryOperation(ctx, id)
	recoveryOK(t, e)
	if !r.Protected {
		t.Fatal("failed transaction committed")
	}
	recoveryOK(t, s.db.QueryRow("PRAGMA synchronous").Scan(&mode))
	if mode != 2 {
		t.Fatal("failed transaction weakened durability")
	}
}

func TestRecoveryLedgerBoundsAndIsolation(t *testing.T) {
	s := openTest(t)
	ctx, release := recoveryGuard(t, s)
	defer release()
	id, file, p := recoveryFixture(t, s, ctx)
	if e := s.StageRecoveryFile(ctx, id, 1, file, 256<<20+1, strings.Repeat("a", 64)); e == nil {
		t.Fatal("oversize accepted")
	}
	p.ArchiveBytes = 9<<30 + 1
	if e := s.PrepareRecoveryOperation(ctx, id, 1, p); e == nil {
		t.Fatal("archive budget ignored")
	}
	for _, table := range []string{"devices", "binary_backups", "config_snapshots", "job_runs"} {
		var n int
		recoveryOK(t, s.db.QueryRow("SELECT count(*) FROM "+table).Scan(&n))
		if n != 0 {
			t.Fatalf("changed %s", table)
		}
	}
	if _, e := s.RecoveryCommittedIDs(ctx, "", 101); e == nil {
		t.Fatal("unbounded page")
	}
	if _, e := s.db.Exec(`INSERT INTO recovery_files(blob_id,operation_id) VALUES('bad',?)`, id); e == nil {
		t.Fatal("invalid schema identity accepted")
	}
}

func TestRecoveryLedgerConcurrentCommit(t *testing.T) {
	s := openTest(t)
	ctx, release := recoveryGuard(t, s)
	defer release()
	id, _, p := recoveryFixture(t, s, ctx)
	recoveryOK(t, s.PrepareRecoveryOperation(ctx, id, 1, p))
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for range 2 {
		wg.Add(1)
		go func() { defer wg.Done(); results <- s.CommitRecoveryOperation(ctx, id, 2, p.PreviewDigest) }()
	}
	wg.Wait()
	close(results)
	passed, conflicted := 0, 0
	for e := range results {
		if e == nil {
			passed++
		} else if errors.Is(e, ErrRecoveryConflict) {
			conflicted++
		} else {
			t.Fatal(e)
		}
	}
	if passed != 1 || conflicted != 1 {
		t.Fatalf("commit results %d/%d", passed, conflicted)
	}
}

func TestRecoveryLedgerTotalByteBudget(t *testing.T) {
	s := openTest(t)
	ctx, release := recoveryGuard(t, s)
	defer release()
	id, e := s.CreateRecoveryOperation(ctx)
	recoveryOK(t, e)
	for i := 0; i < 33; i++ {
		f, e := s.ReserveRecoveryFile(ctx, id, 1)
		recoveryOK(t, e)
		e = s.StageRecoveryFile(ctx, id, 1, f, 256<<20, strings.Repeat("a", 64))
		if i < 32 {
			recoveryOK(t, e)
		} else if e == nil {
			t.Fatal("total payload bound exceeded")
		}
	}
}
