package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/BlackVS/gonetik/internal/retention"
)

var ErrRetentionDraftConflict = errors.New("retention draft changed; reload before saving")

// RetentionDraft is not an effective cleanup policy. Revision zero means absent.
type RetentionDraft struct {
	Revision  int64
	Policy    retention.Policy
	UpdatedAt time.Time
	UpdatedBy string
}

func (s *Store) GetRetentionDraft(ctx context.Context) (RetentionDraft, error) {
	var d RetentionDraft
	var at string
	err := s.db.QueryRowContext(ctx, `SELECT revision, keep_last, weekly, monthly, yearly, timezone, updated_at, updated_by FROM retention_draft WHERE id = 1`).Scan(
		&d.Revision, &d.Policy.KeepLast, &d.Policy.Weekly, &d.Policy.Monthly, &d.Policy.Yearly, &d.Policy.Timezone, &at, &d.UpdatedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return RetentionDraft{}, nil
	}
	if err != nil {
		return RetentionDraft{}, err
	}
	d.UpdatedAt, err = time.Parse(time.RFC3339, at)
	if err != nil {
		return RetentionDraft{}, fmt.Errorf("retention draft timestamp: %w", err)
	}
	if _, err := retention.Preview(d.Policy, nil); err != nil {
		return RetentionDraft{}, err
	}
	return d, nil
}

// SaveRetentionDraft requires an authorized caller and a trusted actor identity.
// The conditional write and audit commit together; it cannot activate pruning.
func (s *Store) SaveRetentionDraft(ctx context.Context, p retention.Policy, expectedRevision int64, actor string) (int64, error) {
	if expectedRevision < 0 || expectedRevision == math.MaxInt64 || strings.TrimSpace(actor) == "" {
		return 0, fmt.Errorf("invalid retention draft revision or actor")
	}
	if _, err := retention.Preview(p, nil); err != nil {
		return 0, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var res sql.Result
	if expectedRevision == 0 {
		res, err = tx.ExecContext(ctx, `INSERT INTO retention_draft (id, revision, keep_last, weekly, monthly, yearly, timezone, updated_at, updated_by)
		 VALUES (1, 1, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO NOTHING`, p.KeepLast, p.Weekly, p.Monthly, p.Yearly, p.Timezone, now(), actor)
	} else {
		res, err = tx.ExecContext(ctx, `UPDATE retention_draft SET revision = revision + 1, keep_last = ?, weekly = ?, monthly = ?, yearly = ?, timezone = ?, updated_at = ?, updated_by = ? WHERE id = 1 AND revision = ?`,
			p.KeepLast, p.Weekly, p.Monthly, p.Yearly, p.Timezone, now(), actor, expectedRevision)
	}
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if n != 1 {
		return 0, ErrRetentionDraftConflict
	}
	revision := expectedRevision + 1
	detail, err := json.Marshal(struct {
		Revision int64            `json:"revision"`
		Policy   retention.Policy `json:"policy"`
	}{revision, p})
	if err != nil {
		return 0, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO audit_log (at, actor, action, detail, mutating) VALUES (?, ?, 'retention.draft_saved', ?, 1)`, now(), actor, string(detail))
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return revision, nil
}

// PreviewRetention reads complete metadata and current plan references in one
// snapshot. It never reads backup contents or deletes rows. Results are advisory.
func (s *Store) PreviewRetention(ctx context.Context, p retention.Policy) ([]retention.Decision, error) {
	if _, err := retention.Preview(p, nil); err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	inventory, err := retentionInventory(ctx, tx)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return retention.Preview(p, inventory)
}

// retentionInventory reads complete metadata and validates recovery references.
// The caller owns the transaction and its read or writer boundary.
func retentionInventory(ctx context.Context, tx *sql.Tx) ([]retention.Artifact, error) {
	var invalid bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (
	 SELECT 1 FROM change_plan_devices c WHERE
	 (c.pre_snapshot_id IS NOT NULL AND c.pre_snapshot_id != 0 AND NOT EXISTS (SELECT 1 FROM config_snapshots s WHERE s.id = c.pre_snapshot_id AND s.device_id = c.device_id)) OR
	 (c.pre_binary_backup_id IS NOT NULL AND c.pre_binary_backup_id != 0 AND NOT EXISTS (SELECT 1 FROM binary_backups b WHERE b.id = c.pre_binary_backup_id AND b.device_id = c.device_id)))`).Scan(&invalid)
	if err != nil {
		return nil, err
	}
	if invalid {
		return nil, fmt.Errorf("retention inventory has inconsistent change-plan references")
	}
	rows, err := tx.QueryContext(ctx, `SELECT s.id, s.device_id, 'text', s.sensitive, s.taken_at,
	 EXISTS (SELECT 1 FROM change_plan_devices c WHERE c.pre_snapshot_id = s.id), s.protected
	 FROM config_snapshots s
	 UNION ALL
	 SELECT b.id, b.device_id, 'binary', 0, b.taken_at,
	 EXISTS (SELECT 1 FROM change_plan_devices c WHERE c.pre_binary_backup_id = b.id), b.protected
	 FROM binary_backups b`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var inventory []retention.Artifact
	for rows.Next() {
		var a retention.Artifact
		var at string
		var sensitive int
		if err := rows.Scan(&a.ID, &a.DeviceID, &a.Kind, &sensitive, &at, &a.RollbackReferenced, &a.Protected); err != nil {
			return nil, err
		}
		if sensitive != 0 && sensitive != 1 {
			return nil, fmt.Errorf("invalid retention export mode")
		}
		a.Sensitive = sensitive == 1
		a.TakenAt, err = time.Parse(time.RFC3339, at)
		if err != nil {
			return nil, fmt.Errorf("invalid retention artifact timestamp: %w", err)
		}
		inventory = append(inventory, a)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return inventory, nil
}
