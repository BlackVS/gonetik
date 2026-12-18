package sqlite

import (
	"context"
	"database/sql"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

// InsertSnapshot stores one config snapshot; rawZstd/canonZstd are the
// zstd-compressed raw and canonical texts (compression is the caller's job).
func (s *Store) InsertSnapshot(ctx context.Context, snap domain.ConfigSnapshot, rawZstd, canonZstd []byte) (int64, error) {
	at := now()
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO config_snapshots
		   (device_id, taken_at, canon_sha256, raw_zstd, canon_zstd, os_version, changed, reason, job_run_id, sensitive, checked_at, protected)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		snap.DeviceID, at, snap.SHA256, rawZstd, canonZstd,
		snap.OSVersion, snap.Changed, snap.Reason, nullID(snap.JobRunID), snap.Sensitive, at, snap.Protected)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// MarkSnapshotChecked records a successful unchanged export without rewriting
// the revision's capture time or adding another snapshot.
func (s *Store) MarkSnapshotChecked(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE config_snapshots SET checked_at = ? WHERE id = ?`, now(), id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n == 0 {
		return sql.ErrNoRows
	}
	return err
}

// LatestSnapshotMeta returns the newest snapshot's id and canonical hash for
// a device; ("", 0) when the device has no snapshots yet.
func (s *Store) LatestSnapshotMeta(ctx context.Context, deviceID int64) (id int64, hash string, err error) {
	err = s.db.QueryRowContext(ctx,
		`SELECT id, canon_sha256 FROM config_snapshots
		 WHERE device_id = ? ORDER BY taken_at DESC, id DESC LIMIT 1`, deviceID).
		Scan(&id, &hash)
	if err == sql.ErrNoRows {
		return 0, "", nil
	}
	return id, hash, err
}

// LatestSnapshotMetaForMode selects the backup comparison baseline. Plain and
// sensitive exports are separate histories: equal text must not refresh the
// other mode's check time, and differing text must not produce a cross-mode diff.
// It returns a zero id and empty hash when this mode has no retained snapshot.
func (s *Store) LatestSnapshotMetaForMode(ctx context.Context, deviceID int64, sensitive bool) (id int64, hash string, err error) {
	err = s.db.QueryRowContext(ctx,
		`SELECT id, canon_sha256 FROM config_snapshots
		 WHERE device_id = ? AND sensitive = ? ORDER BY taken_at DESC, id DESC LIMIT 1`, deviceID, sensitive).
		Scan(&id, &hash)
	if err == sql.ErrNoRows {
		return 0, "", nil
	}
	return id, hash, err
}

// LatestSnapshotPair anchors the default diff on the latest retained capture.
// A zero oldID means no pair, even if another mode has a longer history.
func (s *Store) LatestSnapshotPair(ctx context.Context, deviceID int64) (oldID, newID int64, err error) {
	newID, _, err = s.LatestSnapshotMeta(ctx, deviceID)
	if err != nil || newID == 0 {
		return 0, 0, err
	}
	oldID, err = s.PreviousSnapshotID(ctx, newID)
	return oldID, newID, err
}

// PreviousSnapshotID returns the preceding retained capture in this device's
// export mode. Use the stored timestamp and ID even for captures outside the UI page.
func (s *Store) PreviousSnapshotID(ctx context.Context, id int64) (int64, error) {
	var previous int64
	err := s.db.QueryRowContext(ctx, `SELECT p.id FROM config_snapshots c
 JOIN config_snapshots p ON p.device_id=c.device_id AND p.sensitive=c.sensitive
 WHERE c.id=? AND (p.taken_at,p.id)<(c.taken_at,c.id)
 ORDER BY p.taken_at DESC,p.id DESC LIMIT 1`, id).Scan(&previous)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	return previous, err
}

const snapMetaCols = `id, device_id, taken_at, canon_sha256, os_version, changed, reason, COALESCE(job_run_id, 0), sensitive, checked_at, protected`

func scanSnapMeta(row interface{ Scan(...any) error }) (domain.ConfigSnapshot, error) {
	var sn domain.ConfigSnapshot
	var taken, checked string
	err := row.Scan(&sn.ID, &sn.DeviceID, &taken, &sn.SHA256, &sn.OSVersion,
		&sn.Changed, &sn.Reason, &sn.JobRunID, &sn.Sensitive, &checked, &sn.Protected)
	if err != nil {
		return sn, err
	}
	sn.TakenAt, _ = time.Parse(time.RFC3339, taken)
	sn.CheckedAt, _ = time.Parse(time.RFC3339, checked)
	return sn, nil
}

// ListSnapshots returns snapshot metadata (no bodies), newest first.
func (s *Store) ListSnapshots(ctx context.Context, deviceID int64, limit int) ([]domain.ConfigSnapshot, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+snapMetaCols+` FROM config_snapshots
		 WHERE device_id = ? ORDER BY taken_at DESC, id DESC LIMIT ?`, deviceID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.ConfigSnapshot
	for rows.Next() {
		sn, err := scanSnapMeta(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sn)
	}
	return out, rows.Err()
}

// GetSnapshotMeta returns one snapshot's metadata.
func (s *Store) GetSnapshotMeta(ctx context.Context, id int64) (domain.ConfigSnapshot, error) {
	return scanSnapMeta(s.db.QueryRowContext(ctx,
		`SELECT `+snapMetaCols+` FROM config_snapshots WHERE id = ?`, id))
}

// SnapshotBlobs returns the compressed raw and canonical bodies.
func (s *Store) SnapshotBlobs(ctx context.Context, id int64) (rawZstd, canonZstd []byte, err error) {
	err = s.db.QueryRowContext(ctx,
		`SELECT raw_zstd, canon_zstd FROM config_snapshots WHERE id = ?`, id).
		Scan(&rawZstd, &canonZstd)
	return
}

// PruneSnapshots enforces retention: unchanged snapshots older than
// unchangedBefore go first; changed snapshots older than changedBefore go
// too, except each device's newest snapshot in each sensitive mode survives
// as that mode's change-detection baseline. Change-plan rollback references
// also survive, regardless of the plan's status or referenced device.
func (s *Store) PruneSnapshots(ctx context.Context, unchangedBefore, changedBefore time.Time) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if err := requireLegacyRetention(ctx, tx); err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx, `
		DELETE FROM config_snapshots WHERE id IN (
		  SELECT c.id FROM config_snapshots c
		  WHERE c.protected=0 AND c.id NOT IN (
		    SELECT MAX(id) FROM config_snapshots WHERE protected=0 GROUP BY device_id, sensitive
		  )
		  AND NOT EXISTS (SELECT 1 FROM change_plan_devices p WHERE p.pre_snapshot_id = c.id)
		  AND (
		    (c.changed = 0 AND c.taken_at < ?) OR
		    (c.changed = 1 AND c.taken_at < ?)
		  )
		)`,
		unchangedBefore.UTC().Format(time.RFC3339),
		changedBefore.UTC().Format(time.RFC3339))
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return n, nil
}
