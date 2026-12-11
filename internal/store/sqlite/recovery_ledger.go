package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"math"

	"github.com/BlackVS/gonetik/internal/blob"
)

// These are internal ownership records, not verified artifact metadata. The
// future payload service must authenticate/hash files before acknowledging
// staging, preparing, committing or acknowledging durable cleanup here.
type RecoveryOperation struct {
	ID, State, IntentDigest, ArchiveDigest, PreviewDigest, CleanupOutcome string
	Revision, Generation, ArchiveBytes                                    int64
	Protected                                                             bool
}
type RecoveryFile struct {
	BlobID, State, SHA256 string
	Bytes                 int64
}
type RecoveryPreparation struct {
	IntentDigest, ArchiveDigest, PreviewDigest, PreviousID string
	ArchiveBytes                                           int64
}

const recoverySelect = `SELECT id,revision,state,protected,coalesce(intent_digest,''),coalesce(generation,0),coalesce(archive_digest,''),coalesce(archive_bytes,0),coalesce(preview_digest,''),cleanup_outcome FROM recovery_operations`

func readRecovery(ctx context.Context, q certificateQuerier, id string) (r RecoveryOperation, e error) {
	e = q.QueryRowContext(ctx, recoverySelect+` WHERE id=?`, id).Scan(&r.ID, &r.Revision, &r.State, &r.Protected, &r.IntentDigest, &r.Generation, &r.ArchiveDigest, &r.ArchiveBytes, &r.PreviewDigest, &r.CleanupOutcome)
	if errors.Is(e, sql.ErrNoRows) {
		return RecoveryOperation{}, ErrRecoveryNotFound
	}
	if e != nil {
		return RecoveryOperation{}, ErrRecoveryStorage
	}
	return
}

func (s *Store) RecoveryNamespace(ctx context.Context) (string, error) {
	var id string
	if s.db.QueryRowContext(ctx, `SELECT id FROM recovery_namespace WHERE singleton=1`).Scan(&id) != nil {
		return "", ErrRecoveryStorage
	}
	return id, nil
}

// RecoveryOperation is the local administrative status path, including hidden
// operations. It does not authorize an artifact read or export.
func (s *Store) RecoveryOperation(ctx context.Context, id string) (RecoveryOperation, error) {
	if !certificateHex(id, 32) {
		return RecoveryOperation{}, ErrRecoveryNotFound
	}
	return readRecovery(ctx, s.db, id)
}

func (s *Store) CreateRecoveryOperation(ctx context.Context) (string, error) {
	id, e := blob.NewID()
	if e != nil {
		return "", ErrRecoveryStorage
	}
	e = s.recoveryTx(ctx, func(tx *sql.Tx) error {
		_, e := tx.ExecContext(ctx, `INSERT INTO recovery_operations(id,created_at,updated_at) VALUES(?,?,?)`, id, now(), now())
		if e != nil {
			return ErrRecoveryStorage
		}
		return nil
	})
	if e != nil {
		return "", e
	}
	return id, nil
}

func recoveryVersion(ctx context.Context, tx *sql.Tx, id string, rev int64, states ...string) (RecoveryOperation, error) {
	if !certificateHex(id, 32) || rev < 1 || rev == math.MaxInt64 {
		return RecoveryOperation{}, ErrRecoveryConflict
	}
	r, e := readRecovery(ctx, tx, id)
	if e != nil {
		return r, e
	}
	if r.Revision != rev {
		return r, ErrRecoveryConflict
	}
	for _, state := range states {
		if r.State == state {
			return r, nil
		}
	}
	return r, ErrRecoveryConflict
}

func (s *Store) ReserveRecoveryFile(ctx context.Context, id string, rev int64) (string, error) {
	return s.reserveRecoveryFile(ctx, id, rev, nil)
}

func (s *Store) reserveRecoveryFile(ctx context.Context, id string, rev int64, available func(string) bool) (string, error) {
	file, e := blob.NewID()
	if e != nil {
		return "", ErrRecoveryStorage
	}
	if available != nil && !available(file) {
		return "", ErrRecoveryConflict
	}
	e = s.recoveryTx(ctx, func(tx *sql.Tx) error {
		if _, e := recoveryVersion(ctx, tx, id, rev, "preparing"); e != nil {
			return e
		}
		var n int
		if tx.QueryRowContext(ctx, `SELECT count(*) FROM recovery_files WHERE operation_id=?`, id).Scan(&n) != nil {
			return ErrRecoveryStorage
		}
		if n >= 4096 {
			return ErrRecoveryStorage
		}
		_, e := tx.ExecContext(ctx, `INSERT INTO recovery_files(blob_id,operation_id) VALUES(?,?)`, file, id)
		if e != nil {
			return ErrRecoveryStorage
		}
		return nil
	})
	if e != nil {
		return "", e
	}
	return file, nil
}

func (s *Store) StageRecoveryFile(ctx context.Context, id string, rev int64, file string, size int64, digest string) error {
	if !certificateHex(file, 32) || !certificateHex(digest, 64) || size < 0 || size > 256<<20 {
		return ErrRecoveryStorage
	}
	return s.recoveryTx(ctx, func(tx *sql.Tx) error {
		if _, e := recoveryVersion(ctx, tx, id, rev, "preparing"); e != nil {
			return e
		}
		var total int64
		if tx.QueryRowContext(ctx, `SELECT coalesce(sum(bytes),0) FROM recovery_files WHERE operation_id=?`, id).Scan(&total) != nil || total > 8<<30-size {
			return ErrRecoveryStorage
		}
		return recoveryCAS(tx.ExecContext(ctx, `UPDATE recovery_files SET state='staged',bytes=?,sha256=? WHERE blob_id=? AND operation_id=? AND state='reserved'`, size, digest, file, id))
	})
}

func (s *Store) PrepareRecoveryOperation(ctx context.Context, id string, rev int64, p RecoveryPreparation) error {
	return s.prepareRecoveryOperation(ctx, id, rev, p, nil)
}

func (s *Store) prepareRecoveryOperation(ctx context.Context, id string, rev int64, p RecoveryPreparation, metadata func(*sql.Tx) error) error {
	if !certificateHex(p.IntentDigest, 64) || !certificateHex(p.ArchiveDigest, 64) || !certificateHex(p.PreviewDigest, 64) || p.ArchiveBytes < 1 || p.ArchiveBytes > 9<<30 {
		return ErrRecoveryStorage
	}
	return s.recoveryTx(ctx, func(tx *sql.Tx) error {
		if _, e := recoveryVersion(ctx, tx, id, rev, "preparing"); e != nil {
			return e
		}
		var count, unfinished int
		if tx.QueryRowContext(ctx, `SELECT count(*),coalesce(sum(state<>'staged'),0) FROM recovery_files WHERE operation_id=?`, id).Scan(&count, &unfinished) != nil {
			return ErrRecoveryStorage
		}
		if count == 0 || unfinished != 0 {
			return ErrRecoveryConflict
		}
		if metadata != nil {
			if e := metadata(tx); e != nil {
				return e
			}
		}
		generation := int64(1)
		var priorID, priorState string
		var priorGeneration int64
		e := tx.QueryRowContext(ctx, `SELECT id,state,generation FROM recovery_operations WHERE intent_digest=? ORDER BY generation DESC LIMIT 1`, p.IntentDigest).Scan(&priorID, &priorState, &priorGeneration)
		if e == nil {
			if p.PreviousID != priorID || (priorState != "failed" && priorState != "cancelled" && priorState != "deleted") || priorGeneration == math.MaxInt64 {
				return &RecoveryDuplicate{OperationID: priorID, State: priorState}
			}
			generation = priorGeneration + 1
		} else if !errors.Is(e, sql.ErrNoRows) {
			return ErrRecoveryStorage
		} else if p.PreviousID != "" {
			return ErrRecoveryConflict
		}
		return recoveryCAS(tx.ExecContext(ctx, `UPDATE recovery_operations SET state='prepared',revision=revision+1,intent_digest=?,generation=?,archive_digest=?,archive_bytes=?,preview_digest=?,updated_at=? WHERE id=? AND revision=? AND state='preparing'`, p.IntentDigest, generation, p.ArchiveDigest, p.ArchiveBytes, p.PreviewDigest, now(), id, rev))
	})
}

func (s *Store) CommitRecoveryOperation(ctx context.Context, id string, rev int64, preview string) error {
	if !certificateHex(preview, 64) {
		return ErrRecoveryConflict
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
		// Catalog-backed operations require the payload service's authenticated
		// verification. This ledger-only transition remains for ledger callers.
		var catalogs int
		if tx.QueryRowContext(ctx, `SELECT count(*) FROM recovery_catalog WHERE operation_id=?`, id).Scan(&catalogs) != nil {
			return ErrRecoveryStorage
		}
		if catalogs != 0 {
			return ErrRecoveryConflict
		}
		r, e := recoveryVersion(ctx, tx, id, rev, "prepared")
		if e != nil {
			return e
		}
		if r.PreviewDigest != preview {
			return ErrRecoveryConflict
		}
		return recoveryCAS(tx.ExecContext(ctx, `UPDATE recovery_operations SET state='committed',revision=revision+1,updated_at=? WHERE id=? AND revision=? AND state='prepared'`, now(), id, rev))
	})
}

// RecoveryCommittedIDs is the visibility boundary, with bounded keyset pages.
func (s *Store) RecoveryCommittedIDs(ctx context.Context, after string, limit int) ([]string, error) {
	return s.recoveryIDs(ctx, after, limit, false)
}

// RecoveryStatusIDs includes hidden operations for local administrative recovery.
func (s *Store) RecoveryStatusIDs(ctx context.Context, after string, limit int) ([]string, error) {
	return s.recoveryIDs(ctx, after, limit, true)
}

func (s *Store) recoveryIDs(ctx context.Context, after string, limit int, all bool) ([]string, error) {
	if (after != "" && !certificateHex(after, 32)) || limit < 1 || limit > 100 {
		return nil, ErrRecoveryStorage
	}
	rows, e := s.db.QueryContext(ctx, `SELECT id FROM recovery_operations WHERE (state='committed' OR ?) AND id>? ORDER BY id LIMIT ?`, all, after, limit)
	if e != nil {
		return nil, ErrRecoveryStorage
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var id string
		if rows.Scan(&id) != nil {
			return nil, ErrRecoveryStorage
		}
		out = append(out, id)
	}
	if rows.Err() != nil {
		return nil, ErrRecoveryStorage
	}
	return out, nil
}

func (s *Store) RecoveryFiles(ctx context.Context, id, after string, limit int) ([]RecoveryFile, error) {
	if s.requireRecovery(ctx) != nil || !certificateHex(id, 32) || (after != "" && !certificateHex(after, 32)) || limit < 1 || limit > 100 {
		return nil, ErrRecoveryConflict
	}
	rows, e := s.db.QueryContext(ctx, `SELECT blob_id,state,coalesce(bytes,0),coalesce(sha256,'') FROM recovery_files WHERE operation_id=? AND blob_id>? ORDER BY blob_id LIMIT ?`, id, after, limit)
	if e != nil {
		return nil, ErrRecoveryStorage
	}
	defer rows.Close()
	out := []RecoveryFile{}
	for rows.Next() {
		var f RecoveryFile
		if rows.Scan(&f.BlobID, &f.State, &f.Bytes, &f.SHA256) != nil {
			return nil, ErrRecoveryStorage
		}
		out = append(out, f)
	}
	if rows.Err() != nil {
		return nil, ErrRecoveryStorage
	}
	return out, nil
}
