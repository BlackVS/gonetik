package sqlite

import (
	"context"
	"database/sql"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

// InsertBinaryBackup imports legacy metadata and supports recovery fixtures.
// New backup producers must use PublishBinaryBackup for atomic row/password publication.
func (s *Store) InsertBinaryBackup(ctx context.Context, b domain.BinaryBackup, passwordRef string, passwordSealed []byte) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO binary_backups
		   (device_id, taken_at, os_version, blob_id, sha256, size_bytes, backup_password_ref, password_sealed, reason, protected)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		b.DeviceID, now(), b.OSVersion, b.BlobID, b.SHA256, b.SizeBytes, passwordRef, passwordSealed, b.Reason, b.Protected)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// SetBinaryBackupPassword re-seals an existing password during offline key rotation.
func (s *Store) SetBinaryBackupPassword(ctx context.Context, id int64, passwordSealed []byte) error {
	_, err := s.db.ExecContext(ctx, `UPDATE binary_backups SET password_sealed = ? WHERE id = ?`, passwordSealed, id)
	return err
}

// SealedPassword is one binary backup's row id and sealed password, for
// master-key rotation. Backups taken before this column existed have no sealed
// password at all (they derive it on demand); rotation migrates those into
// this scheme first — see ListBinaryBackupDerivedPasswords.
type SealedPassword struct {
	ID     int64
	Sealed []byte
}

// ListBinaryBackupSealedPasswords returns every backup's row id and sealed
// password, for master-key rotation to re-seal them under a new key.
func (s *Store) ListBinaryBackupSealedPasswords(ctx context.Context) ([]SealedPassword, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, password_sealed FROM binary_backups WHERE password_sealed IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SealedPassword
	for rows.Next() {
		var p SealedPassword
		if err := rows.Scan(&p.ID, &p.Sealed); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// DerivedPassword identifies a binary backup whose password is not stored but
// re-derived from the master key (the scheme that predates password_sealed).
type DerivedPassword struct {
	ID       int64
	DeviceID int64
	Ref      string // the recorded derivation reference
}

// ListBinaryBackupDerivedPasswords returns the backups still on the deprecated
// derive-on-demand scheme. Rotation must migrate these while it still holds
// the old key: their password lives nowhere but in that key, so once it is
// gone the derivation silently yields a *different* password and the backup —
// encrypted on the router with the old one — can never be restored again.
func (s *Store) ListBinaryBackupDerivedPasswords(ctx context.Context) ([]DerivedPassword, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, device_id, backup_password_ref FROM binary_backups WHERE password_sealed IS NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DerivedPassword
	for rows.Next() {
		var p DerivedPassword
		if err := rows.Scan(&p.ID, &p.DeviceID, &p.Ref); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

const binCols = `id, device_id, taken_at, os_version, blob_id, sha256, size_bytes, reason, protected`

func scanBin(row interface{ Scan(...any) error }) (domain.BinaryBackup, error) {
	var b domain.BinaryBackup
	var taken string
	err := row.Scan(&b.ID, &b.DeviceID, &taken, &b.OSVersion, &b.BlobID, &b.SHA256, &b.SizeBytes, &b.Reason, &b.Protected)
	if err != nil {
		return b, err
	}
	b.TakenAt, _ = time.Parse(time.RFC3339, taken)
	return b, nil
}

// ListBinaryBackups returns a device's binary backups, newest first.
func (s *Store) ListBinaryBackups(ctx context.Context, deviceID int64, limit int) ([]domain.BinaryBackup, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+binCols+` FROM binary_backups
		 WHERE device_id = ? ORDER BY taken_at DESC, id DESC LIMIT ?`, deviceID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.BinaryBackup
	for rows.Next() {
		b, err := scanBin(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// PrunedBackup identifies a removed metadata row. Its file is queued durably;
// use DeletePrunedBlob to recheck references before removing the file.
type PrunedBackup struct {
	ID     int64
	BlobID string
}

// PruneBinaryBackups deletes binary backups taken before cutoff, with two
// protections: the newest keepLast per device always survive regardless of
// age, and any backup referenced by a change plan's pre_binary_backup_id is
// never deleted — it is rollback material for as long as the plan exists.
// Selection and deletion are one write operation. Deletion intents commit with
// the metadata removal, and the returned rows describe committed removals only.
func (s *Store) pruneBinaryBackups(ctx context.Context, cutoff time.Time, keepLast int) ([]PrunedBackup, error) {
	if keepLast < 0 {
		keepLast = 0
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := requireLegacyRetention(ctx, tx); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `
		DELETE FROM binary_backups AS b
		WHERE taken_at < ? AND protected=0
		  AND id NOT IN (
		    SELECT pre_binary_backup_id FROM change_plan_devices
		    WHERE pre_binary_backup_id IS NOT NULL)
		  AND id NOT IN (
		    SELECT id FROM binary_backups b2
		    WHERE b2.device_id = b.device_id AND b2.protected=0
		    ORDER BY b2.taken_at DESC, b2.id DESC LIMIT ?)
		RETURNING id, blob_id`,
		cutoff.UTC().Format(time.RFC3339), keepLast)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var victims []PrunedBackup
	for rows.Next() {
		var v PrunedBackup
		if err := rows.Scan(&v.ID, &v.BlobID); err != nil {
			return nil, err
		}
		victims = append(victims, v)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	for _, v := range victims {
		if _, err := tx.ExecContext(ctx, `INSERT INTO binary_blob_deletions (blob_id) VALUES (?) ON CONFLICT(blob_id) DO NOTHING`, v.BlobID); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return victims, nil
}

// GetBinaryBackup returns one binary backup's metadata, the ref of the
// secret that encrypted the .backup file itself, and (if this backup was
// taken after the password_sealed column was added) the sealed actual
// password — nil for older backups still on the deprecated derivation
// scheme.
func (s *Store) GetBinaryBackup(ctx context.Context, id int64) (domain.BinaryBackup, string, []byte, error) {
	var b domain.BinaryBackup
	var taken, passwordRef string
	var passwordSealed []byte
	err := s.db.QueryRowContext(ctx,
		`SELECT `+binCols+`, backup_password_ref, password_sealed FROM binary_backups WHERE id = ?`, id).
		Scan(&b.ID, &b.DeviceID, &taken, &b.OSVersion, &b.BlobID, &b.SHA256, &b.SizeBytes, &b.Reason, &b.Protected, &passwordRef, &passwordSealed)
	if err == sql.ErrNoRows {
		return b, "", nil, sql.ErrNoRows
	}
	if err != nil {
		return b, "", nil, err
	}
	b.TakenAt, _ = time.Parse(time.RFC3339, taken)
	return b, passwordRef, passwordSealed, nil
}

// DeleteBinaryBackup removes one backup row. Used to unwind a half-written
// backup whose password could not be sealed: such a row lists as healthy but
// can never be restored, which is worse than no backup at all — the operator
// would be counting on it.
func (s *Store) deleteBinaryBackup(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM binary_backups WHERE id = ?`, id)
	return err
}
