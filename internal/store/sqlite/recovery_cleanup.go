package sqlite

import (
	"context"
	"database/sql"
	"errors"

	"github.com/BlackVS/gonetik/internal/blob"
)

func (s *Store) SetRecoveryProtection(ctx context.Context, id string, rev int64, protect bool) error {
	return s.recoveryTx(ctx, func(tx *sql.Tx) error {
		if _, e := recoveryVersion(ctx, tx, id, rev, "committed"); e != nil {
			return e
		}
		return recoveryCAS(tx.ExecContext(ctx, `UPDATE recovery_operations SET protected=?,revision=revision+1,updated_at=? WHERE id=? AND revision=? AND state='committed'`, protect, now(), id, rev))
	})
}

// CleanRecovery resumes an already-fenced cleanup. The trusted storage service
// must supply its isolated recovery blob store, never the live backup root.
// Ownership tombstones remain even after every filesystem checkpoint succeeds.
func (s *Store) CleanRecovery(ctx context.Context, id string, rev int64, blobs *blob.Store) error {
	if blobs == nil {
		return ErrRecoveryStorage
	}
	return s.cleanRecovery(ctx, id, rev, blobs.WithContext(ctx).DiscardReservedDurably)
}

func (s *Store) cleanRecovery(ctx context.Context, id string, rev int64, discard func(string) error) error {
	ctx, release, err := s.AcquireRecovery(ctx)
	if err != nil {
		return err
	}
	defer release()
	ctx, releaseArtifacts, err := s.AcquireArtifacts(ctx, true)
	if err != nil {
		return err
	}
	defer releaseArtifacts()
	if err := s.recoveryTx(ctx, func(tx *sql.Tx) error {
		_, err := recoveryVersion(ctx, tx, id, rev, "cleaning", "deleting")
		return err
	}); err != nil {
		return err
	}
	for after := ""; ; {
		files, err := s.RecoveryFiles(ctx, id, after, 100)
		if err != nil {
			return err
		}
		if len(files) == 0 {
			break
		}
		for _, file := range files {
			if err := ctx.Err(); err != nil {
				return err
			}
			if file.State != "removed" {
				if err := discard(file.BlobID); err != nil {
					if ctx.Err() != nil {
						return ctx.Err()
					}
					return errors.Join(ErrRecoveryStorage, ErrRecoveryCleanup)
				}
				if err := s.AcknowledgeRecoveryRemoval(ctx, id, rev, file.BlobID); err != nil {
					return err
				}
			}
			after = file.BlobID
		}
	}
	return s.FinishRecoveryCleanup(ctx, id, rev)
}

// StartRecoveryCleanup fences publication before any file may be removed.
// The outcome is a fixed category, never an untrusted error or parser message.
func (s *Store) StartRecoveryCleanup(ctx context.Context, id string, rev int64, outcome string) error {
	if outcome != "failed" && outcome != "cancelled" && outcome != "deleted" {
		return ErrRecoveryStorage
	}
	if e := s.requireRecovery(ctx); e != nil {
		return e
	}
	ctx, release, e := s.AcquireArtifacts(ctx, true)
	if e != nil {
		return e
	}
	defer release()
	return s.recoveryTx(ctx, func(tx *sql.Tx) error {
		states := []string{"preparing", "prepared"}
		next := "cleaning"
		if outcome == "deleted" {
			states = []string{"committed"}
			next = "deleting"
		}
		r, e := recoveryVersion(ctx, tx, id, rev, states...)
		if e != nil {
			return e
		}
		if outcome == "deleted" && r.Protected {
			return ErrRecoveryConflict
		}
		return recoveryCAS(tx.ExecContext(ctx, `UPDATE recovery_operations SET state=?,cleanup_outcome=?,revision=revision+1,updated_at=? WHERE id=? AND revision=?`, next, outcome, now(), id, rev))
	})
}

// AcknowledgeRecoveryRemoval records a caller's durable removal proof; it does
// not remove files. The future payload service must hold the recovery guard
// across removal and this acknowledgement. Reservations are never deleted.
func (s *Store) AcknowledgeRecoveryRemoval(ctx context.Context, id string, rev int64, file string) error {
	if !certificateHex(file, 32) {
		return ErrRecoveryStorage
	}
	return s.recoveryTx(ctx, func(tx *sql.Tx) error {
		if _, e := recoveryVersion(ctx, tx, id, rev, "cleaning", "deleting"); e != nil {
			return e
		}
		return recoveryCAS(tx.ExecContext(ctx, `UPDATE recovery_files SET state='removed' WHERE operation_id=? AND blob_id=?`, id, file))
	})
}

func (s *Store) FinishRecoveryCleanup(ctx context.Context, id string, rev int64) error {
	return s.recoveryTx(ctx, func(tx *sql.Tx) error {
		r, e := recoveryVersion(ctx, tx, id, rev, "cleaning", "deleting")
		if e != nil {
			return e
		}
		var n int
		if tx.QueryRowContext(ctx, `SELECT count(*) FROM recovery_files WHERE operation_id=? AND state<>'removed'`, id).Scan(&n) != nil {
			return ErrRecoveryStorage
		}
		if n != 0 {
			return ErrRecoveryConflict
		}
		if _, e := tx.ExecContext(ctx, `DELETE FROM recovery_secrets WHERE artifact_id IN (SELECT id FROM recovery_artifacts WHERE operation_id=?)`, id); e != nil {
			return ErrRecoveryStorage
		}
		// Keep the operation, source tuples and file ownership tombstones, while
		// releasing the full catalog and current links after durable removal.
		for _, query := range []string{
			`DELETE FROM recovery_associations WHERE recovery_device_id IN (SELECT id FROM recovery_devices WHERE operation_id=?)`,
			`DELETE FROM recovery_artifacts WHERE operation_id=?`,
			`DELETE FROM recovery_devices WHERE operation_id=?`,
			`DELETE FROM recovery_catalog WHERE operation_id=?`,
		} {
			if _, e := tx.ExecContext(ctx, query, id); e != nil {
				return ErrRecoveryStorage
			}
		}
		return recoveryCAS(tx.ExecContext(ctx, `UPDATE recovery_operations SET state=?,revision=revision+1,updated_at=? WHERE id=? AND revision=?`, r.CleanupOutcome, now(), id, rev))
	})
}
