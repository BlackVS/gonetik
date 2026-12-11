package sqlite

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/BlackVS/gonetik/internal/retention"
)

var ErrBackupReferenced = errors.New("backup is required by a change plan for recovery")
var ErrBackupChanged = errors.New("backup changed since confirmation; reload and try again")
var ErrBackupProtected = errors.New("backup is protected; remove protection before deleting")

type BackupDeletionInfo struct {
	TakenAt, Identity string
	Protected         bool
}

func (s *Store) BackupForDeletion(ctx context.Context, deviceID, id int64, kind retention.Kind) (BackupDeletionInfo, error) {
	return backupForDeletion(ctx, s.db, deviceID, id, kind)
}

func backupForDeletion(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, deviceID, id int64, kind retention.Kind) (BackupDeletionInfo, error) {
	query := `SELECT taken_at, canon_sha256, checked_at || ':' || COALESCE(job_run_id,0) || ':' || sensitive, raw_zstd, protected FROM config_snapshots WHERE id=? AND device_id=?`
	if kind == retention.Binary {
		query = `SELECT taken_at,sha256,blob_id,X'',protected FROM binary_backups WHERE id=? AND device_id=?`
	} else if kind != retention.Text {
		return BackupDeletionInfo{}, fmt.Errorf("invalid backup kind")
	}
	var values [3]string
	var raw []byte
	var protected bool
	if err := q.QueryRowContext(ctx, query, id, deviceID).Scan(&values[0], &values[1], &values[2], &raw, &protected); err != nil {
		return BackupDeletionInfo{}, err
	}
	if kind == retention.Text {
		values[2] += fmt.Sprintf(":%x", sha256.Sum256(raw))
	}
	values[2] += fmt.Sprintf(":protected=%t", protected)
	identity, err := json.Marshal(values)
	return BackupDeletionInfo{TakenAt: values[0], Identity: string(identity), Protected: protected}, err
}

// DeleteBackupArtifact commits metadata removal, audit and any file-cleanup
// intent together. The engine owns the device claim around this operation.
func (s *Store) deleteBackupArtifact(ctx context.Context, deviceID, id int64, kind retention.Kind, expected, actor string) (string, error) {
	if deviceID <= 0 || id <= 0 || strings.TrimSpace(actor) == "" {
		return "", fmt.Errorf("invalid backup deletion request")
	}
	table, reference, blobColumn := "config_snapshots", "pre_snapshot_id", "''"
	switch kind {
	case retention.Text:
	case retention.Binary:
		table, reference, blobColumn = "binary_backups", "pre_binary_backup_id", "blob_id"
	default:
		return "", fmt.Errorf("invalid backup kind")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE devices SET id=id WHERE id=?`, deviceID); err != nil {
		return "", err
	}
	current, err := backupForDeletion(ctx, tx, deviceID, id, kind)
	if err != nil {
		return "", err
	}
	if current.Identity != expected {
		return "", ErrBackupChanged
	}
	if current.Protected {
		return "", ErrBackupProtected
	}
	var blob string
	if err := tx.QueryRowContext(ctx, `SELECT `+blobColumn+` FROM `+table+` WHERE id=? AND device_id=?`, id, deviceID).Scan(&blob); err != nil {
		return "", err
	}
	var referenced bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM change_plan_devices WHERE `+reference+`=?)`, id).Scan(&referenced); err != nil {
		return "", err
	}
	if referenced {
		return "", ErrBackupReferenced
	}
	result, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE id=? AND device_id=?`, id, deviceID)
	if err != nil {
		return "", err
	}
	removed, err := result.RowsAffected()
	if err != nil {
		return "", err
	}
	if removed != 1 {
		return "", fmt.Errorf("backup was not deleted")
	}
	if kind == retention.Binary {
		if _, err := tx.ExecContext(ctx, `INSERT INTO binary_blob_deletions(blob_id,manual) VALUES(?,1) ON CONFLICT(blob_id) DO UPDATE SET manual=1`, blob); err != nil {
			return "", err
		}
	}
	detail, err := json.Marshal(struct {
		Kind retention.Kind `json:"kind"`
		ID   int64          `json:"id"`
	}{kind, id})
	if err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit_log(at,actor,action,device_id,detail,mutating) VALUES(?,?,'backup.delete',?,?,1)`, now(), actor, deviceID, string(detail)); err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return blob, nil
}
