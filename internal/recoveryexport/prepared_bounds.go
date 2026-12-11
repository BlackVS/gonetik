package recoveryexport

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"time"
)

// These preflights run inside the same read snapshot as selection. Lengths
// are checked before SQLite values can allocate large strings in Go.
func checkCaptureDevices(ctx context.Context, tx *sql.Tx, s Selection, maxCount int) (int, error) {
	where := ""
	var args []any
	if !s.AllDevices {
		where = " WHERE id IN (" + strings.TrimSuffix(strings.Repeat("?,", len(s.DeviceIDs)), ",") + ")"
		for _, id := range s.DeviceIDs {
			args = append(args, id)
		}
	}
	var count, maxBytes int64
	err := tx.QueryRowContext(ctx, `SELECT count(*),COALESCE(max(length(CAST(instance_id AS BLOB))+length(CAST(name AS BLOB))+length(CAST(address AS BLOB))+length(CAST(board AS BLOB))+length(CAST(os_version AS BLOB))),0) FROM devices`+where, args...).Scan(&count, &maxBytes)
	if err != nil || count <= 0 || count > int64(maxCount) || maxBytes > 4096 {
		return 0, errors.New("capture inventory count or metadata limit exceeded")
	}
	return int(count), nil
}

func checkCaptureArtifact(ctx context.Context, tx *sql.Tx, id int64, k Kind) error {
	query := `SELECT length(CAST(taken_at AS BLOB))+length(CAST(checked_at AS BLOB))+length(CAST(os_version AS BLOB))+length(CAST(canon_sha256 AS BLOB)) FROM config_snapshots WHERE device_id=? AND sensitive=? ORDER BY taken_at DESC,id DESC LIMIT 1`
	args := []any{id, k == Sensitive}
	if k == Binary {
		query = `SELECT length(CAST(taken_at AS BLOB))+length(CAST(os_version AS BLOB))+length(CAST(blob_id AS BLOB))+length(CAST(sha256 AS BLOB))+length(CAST(backup_password_ref AS BLOB)) FROM binary_backups WHERE device_id=? ORDER BY taken_at DESC,id DESC LIMIT 1`
		args = []any{id}
	}
	var n int64
	if tx.QueryRowContext(ctx, query, args...).Scan(&n) != nil || n > 4096 {
		return errors.New("capture artifact metadata missing or oversized")
	}
	return nil
}

func checkCaptureWAL(path string, limit int64) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("capture WAL unavailable")
	}
	if info.Size() > limit {
		return errors.New("capture WAL limit exceeded")
	}
	return nil
}

// Polling bounds the WAL retained by this snapshot; it is not a quota on
// writers. A write between samples may overshoot the limit before cancellation.
func watchCaptureWAL(parent context.Context, path string, limit int64) (context.Context, func()) {
	ctx, cancel := context.WithCancelCause(parent)
	if err := checkCaptureWAL(path, limit); err != nil {
		cancel(err)
	}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(25 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-stop:
				return
			case <-ticker.C:
				if err := checkCaptureWAL(path, limit); err != nil {
					cancel(err)
					return
				}
			}
		}
	}()
	return ctx, func() { close(stop); <-done }
}
