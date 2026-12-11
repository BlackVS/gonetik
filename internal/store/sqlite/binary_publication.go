package sqlite

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/secret"
)

// ReserveBinaryBlob records cleanup before any file is written. The caller holds
// exclusive artifact ownership until publication or its cleanup completes.
func (s *Store) ReserveBinaryBlob(ctx context.Context, id string) error {
	if err := s.requireArtifactWriter(ctx); err != nil {
		return err
	}
	if len(id) != 32 || strings.ToLower(id) != id {
		return errors.New("invalid binary blob ID")
	}
	if _, err := hex.DecodeString(id); err != nil {
		return errors.New("invalid binary blob ID")
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO binary_blob_deletions(blob_id,manual) VALUES (?,1)`, id)
	return err
}

// PublishBinaryBackup obtains the ID, seals its ID-bound password and publishes
// both in one transaction. An uncertain commit is reconciled by the deletion
// intent and reference check, never by blindly unlinking the blob.
func (s *Store) PublishBinaryBackup(ctx context.Context, b domain.BinaryBackup, seal func(int64) ([]byte, error)) (int64, error) {
	if err := s.requireArtifactWriter(ctx); err != nil {
		return 0, err
	}
	if seal == nil {
		return 0, errors.New("backup password sealer is required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var reserved int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM binary_blob_deletions WHERE blob_id=?`, b.BlobID).Scan(&reserved); err != nil || reserved != 1 {
		return 0, errors.New("binary blob reservation is required")
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO binary_backups
	(device_id,taken_at,os_version,blob_id,sha256,size_bytes,backup_password_ref,password_sealed,reason,protected)
	VALUES (?,?,?,?,?,?,?,NULL,?,?)`, b.DeviceID, now(), b.OSVersion, b.BlobID, b.SHA256, b.SizeBytes, secret.SealedBinaryBackupPasswordRef, b.Reason, b.Protected)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	sealed, err := seal(id)
	if err != nil || len(sealed) == 0 {
		return 0, errors.New("cannot seal backup password")
	}
	if _, err = tx.ExecContext(ctx, `UPDATE binary_backups SET password_sealed=? WHERE id=?`, sealed, id); err != nil {
		return 0, err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM binary_blob_deletions WHERE blob_id=?`, b.BlobID); err != nil {
		return 0, err
	}
	if err = tx.Commit(); err != nil {
		return 0, err
	}
	return id, nil
}
