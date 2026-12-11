package sqlite

import (
	"bytes"
	"context"
	"errors"
	"io"
	"path/filepath"
	"testing"

	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/secret"
)

func TestRecoveryLedgerCleanupFilesReopen(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "state.db")
	s, err := Open(db)
	recoveryOK(t, err)
	box, err := secret.New(bytes.Repeat([]byte{0x37}, 32))
	recoveryOK(t, err)
	b, err := blob.NewOwned(filepath.Join(dir, "recovery", "blobs"), box, s.BlobWork)
	recoveryOK(t, err)
	ctx, release := recoveryGuard(t, s)
	id, err := s.CreateRecoveryOperation(ctx)
	recoveryOK(t, err)
	var ids []string
	for range 2 {
		f, err := s.ReserveRecoveryFile(ctx, id, 1)
		recoveryOK(t, err)
		ids = append(ids, f)
		_, err = b.Put(f, bytes.NewReader([]byte("synthetic recovery data")))
		recoveryOK(t, err)
	}
	unowned, err := blob.NewID()
	recoveryOK(t, err)
	_, err = b.Put(unowned, bytes.NewReader([]byte("unrelated data")))
	recoveryOK(t, err)
	recoveryOK(t, s.StartRecoveryCleanup(ctx, id, 1, "failed"))
	release()
	// Simulate a process interruption after filesystem checkpoint but before ack.
	err = s.cleanRecovery(context.Background(), id, 2, func(f string) error {
		if err := b.DiscardReservedDurably(f); err != nil {
			return err
		}
		return errors.New("interrupted before acknowledgement")
	})
	if !errors.Is(err, ErrRecoveryStorage) {
		t.Fatal(err)
	}
	r, err := s.RecoveryOperation(context.Background(), id)
	recoveryOK(t, err)
	if r.State != "cleaning" || r.Revision != 2 {
		t.Fatal("cleanup completed prematurely", r)
	}
	ctx, release = recoveryGuard(t, s)
	before, err := s.RecoveryFiles(ctx, id, "", 100)
	recoveryOK(t, err)
	for _, file := range before {
		if file.State == "removed" {
			t.Fatal("interrupted removal was acknowledged")
		}
	}
	release()
	recoveryOK(t, s.Close())
	s, err = Open(db)
	recoveryOK(t, err)
	defer s.Close()
	b, err = blob.NewOwned(filepath.Join(dir, "recovery", "blobs"), box, s.BlobWork)
	recoveryOK(t, err)
	recoveryOK(t, s.CleanRecovery(context.Background(), id, 2, b))
	r, err = s.RecoveryOperation(context.Background(), id)
	recoveryOK(t, err)
	if r.State != "failed" || r.Revision != 3 {
		t.Fatal(r)
	}
	ctx, release = recoveryGuard(t, s)
	defer release()
	files, err := s.RecoveryFiles(ctx, id, "", 100)
	recoveryOK(t, err)
	if len(files) != 2 {
		t.Fatal("ownership lost")
	}
	for _, f := range files {
		if f.State != "removed" {
			t.Fatal("unfinished reservation", f)
		}
	}
	for _, f := range ids {
		if err := b.Get(f, io.Discard); err == nil {
			t.Fatal("owned payload remains")
		}
	}
	recoveryOK(t, b.Get(unowned, io.Discard))
}

func TestRecoveryLedgerCleanupFencesAndPages(t *testing.T) {
	s := openTest(t)
	ctx, release := recoveryGuard(t, s)
	defer release()
	id, _, p := recoveryFixture(t, s, ctx)
	for _, rev := range []int64{1, 2, 3} {
		err := s.cleanRecovery(ctx, id, rev, func(string) error { t.Fatal("cleanup touched visible or unfenced data"); return nil })
		recoveryConflict(t, err)
		if rev == 1 {
			recoveryOK(t, s.PrepareRecoveryOperation(ctx, id, 1, p))
		}
		if rev == 2 {
			recoveryOK(t, s.CommitRecoveryOperation(ctx, id, 2, p.PreviewDigest))
		}
	}
	recoveryConflict(t, s.StartRecoveryCleanup(ctx, id, 3, "deleted"))
	recoveryOK(t, s.SetRecoveryProtection(ctx, id, 3, false))
	recoveryOK(t, s.StartRecoveryCleanup(ctx, id, 4, "deleted"))
	recoveryConflict(t, s.cleanRecovery(ctx, id, 4, func(string) error { t.Fatal("stale revision removed data"); return nil }))
	recoveryOK(t, s.cleanRecovery(ctx, id, 5, func(string) error { return nil }))
	// More than one page, with no payload allocation. Each ID must be visited once.
	id, err := s.CreateRecoveryOperation(ctx)
	recoveryOK(t, err)
	want := map[string]bool{}
	for range 205 {
		f, err := s.ReserveRecoveryFile(ctx, id, 1)
		recoveryOK(t, err)
		want[f] = true
	}
	recoveryOK(t, s.StartRecoveryCleanup(ctx, id, 1, "cancelled"))
	recoveryOK(t, s.cleanRecovery(ctx, id, 2, func(f string) error {
		if !want[f] {
			t.Fatal("foreign or repeated ID", f)
		}
		delete(want, f)
		return nil
	}))
	if len(want) != 0 {
		t.Fatal("page skipped")
	}
}
