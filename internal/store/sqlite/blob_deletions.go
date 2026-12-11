package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// PendingBlobDeletions pages through durable cleanup intents by blob ID.
// Callers advance after to the last ID even when deleting that file fails.
func (s *Store) PendingBlobDeletions(ctx context.Context, after string) ([]string, error) {
	return s.pendingBlobDeletions(ctx, after, false)
}

// PendingManualBlobDeletions selects explicit deletions independently of the
// retention configuration that governs automatic cleanup.
func (s *Store) PendingManualBlobDeletions(ctx context.Context, after string) ([]string, error) {
	return s.pendingBlobDeletions(ctx, after, true)
}

func (s *Store) pendingBlobDeletions(ctx context.Context, after string, manualOnly bool) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT blob_id FROM binary_blob_deletions WHERE blob_id > ? AND (?=0 OR manual=1) ORDER BY blob_id LIMIT 100`, after, manualOnly)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// DeletePrunedBlob removes a queued file only while no backup row references it.
// remove must be a short local operation, accept already-missing files, and not
// call the store: the transaction holds its write lock through the callback.
// A file removed before a failed commit is safely retried on the next pass.
func (s *Store) deletePrunedBlob(ctx context.Context, id string, remove func(string) error) (bool, error) {
	if remove == nil {
		return false, fmt.Errorf("blob removal callback is required")
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	// Once file removal starts, cancellation must not release the write lock
	// underneath it. Acquisition and the selecting statement remain cancellable.
	tx, err := conn.BeginTx(context.WithoutCancel(ctx), nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var selected string
	err = tx.QueryRowContext(ctx, `DELETE FROM binary_blob_deletions
	 WHERE blob_id = ? AND NOT EXISTS (SELECT 1 FROM binary_backups WHERE blob_id = ?)
	 RETURNING blob_id`, id, id).Scan(&selected)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if err := remove(selected); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}
