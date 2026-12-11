package sqlite

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
)

func (s *Store) FailedExternalCopiesAfter(ctx context.Context, after int64, limit int) ([]int64, error) {
	if after < 0 || limit < 1 || limit > 8 {
		return nil, errors.New("invalid external cleanup page")
	}
	rows, err := s.db.QueryContext(ctx, `SELECT c.run_id FROM external_copies c JOIN job_runs r ON r.id=c.run_id WHERE c.closed=0 AND r.state='failed' AND c.run_id>? ORDER BY c.run_id LIMIT ?`, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err = rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// Cleanup takes a new fence while leaving the failed job's execution history
// intact. The caller holds the external operation permit and device lease.
func (s *Store) ClaimFailedExternalCopy(ctx context.Context, id int64, owner string) (ExternalCopy, error) {
	token := make([]byte, 16)
	if _, err := rand.Read(token); err != nil {
		return ExternalCopy{}, err
	}
	res, err := s.copyExec(ctx, `UPDATE external_copies SET fence=? WHERE run_id=? AND closed=0 AND EXISTS(SELECT 1 FROM job_runs r JOIN device_locks l ON l.device_id=r.device_id WHERE r.id=run_id AND r.state='failed' AND l.owner=? AND l.expires_at>?)`, hex.EncodeToString(token), id, owner, now())
	if err != nil {
		return ExternalCopy{}, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return ExternalCopy{}, err
	}
	if n != 1 {
		return ExternalCopy{}, ErrCopyFence
	}
	return s.ExternalCopy(ctx, id)
}

func (s *Store) SaveExternalCopyCleanup(ctx context.Context, c ExternalCopy, owner string) error {
	tx, close, err := s.copyTransaction(ctx)
	if err != nil {
		return err
	}
	defer close()
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE external_copies SET phase=?,reservation=?,capture_receipt=?,transfer_receipt=?,failure=?,closed=? WHERE run_id=? AND closed=0 AND fence=? AND EXISTS(SELECT 1 FROM job_runs r JOIN device_locks l ON l.device_id=r.device_id WHERE r.id=run_id AND r.state='failed' AND l.owner=? AND l.expires_at>?)`, c.Phase, c.Reservation, c.CaptureReceipt, c.TransferReceipt, c.Failure, c.Closed, c.RunID, c.Fence, owner, now())
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrCopyFence
	}
	if c.Closed {
		detail, err := json.Marshal(map[string]any{"run_id": c.RunID, "phase": c.Phase})
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO audit_log(at,actor,action,detail,mutating) VALUES(?,'system','external_copy.cleaned_up',?,1)`, now(), string(detail)); err != nil {
			return err
		}
	}
	return tx.Commit()
}
