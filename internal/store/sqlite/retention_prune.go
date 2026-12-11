package sqlite

import (
	"context"
	"fmt"

	"github.com/BlackVS/gonetik/internal/retention"
)

// CalendarPruneResult counts only committed metadata removals. Binary files are
// queued for DeletePrunedBlob; this operation performs no filesystem access.
type CalendarPruneResult struct{ Text, Binary int64 }

// PruneCalendarRetention recomputes selection under one writer transaction.
// No cached preview or supplied policy can authorize deletion. A caller must
// explicitly select calendar mode and pass its current positive revision.
// Scheduler and GUI integration remain separate.
func (s *Store) pruneCalendarRetention(ctx context.Context, expectedRevision int64) (CalendarPruneResult, error) {
	var zero CalendarPruneResult
	if expectedRevision <= 0 {
		return zero, ErrRetentionSelectionConflict
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE retention_selection SET revision=revision WHERE id=1`); err != nil {
		return zero, err
	}
	selected, err := readRetentionSelection(ctx, tx)
	if err != nil {
		return zero, err
	}
	if selected.Revision != expectedRevision || selected.Mode != "calendar" {
		return zero, ErrRetentionSelectionConflict
	}
	inventory, err := retentionInventory(ctx, tx)
	if err != nil {
		return zero, err
	}
	decisions, err := retention.Preview(selected.Policy, inventory)
	if err != nil {
		return zero, err
	}
	var result CalendarPruneResult
	for _, d := range decisions {
		if d.Keep {
			continue
		}
		if d.Artifact.Kind == retention.Text {
			res, err := tx.ExecContext(ctx, `DELETE FROM config_snapshots WHERE id=?`, d.Artifact.ID)
			if err != nil {
				return zero, err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return zero, err
			}
			if n != 1 {
				return zero, fmt.Errorf("calendar retention snapshot was not deleted")
			}
			result.Text++
		} else {
			var blob string
			if err := tx.QueryRowContext(ctx, `DELETE FROM binary_backups WHERE id=? RETURNING blob_id`, d.Artifact.ID).Scan(&blob); err != nil {
				return zero, err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO binary_blob_deletions (blob_id) VALUES (?) ON CONFLICT(blob_id) DO NOTHING`, blob); err != nil {
				return zero, err
			}
			result.Binary++
		}
	}
	if err := tx.Commit(); err != nil {
		return zero, err
	}
	return result, nil
}
