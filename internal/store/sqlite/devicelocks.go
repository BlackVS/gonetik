package sqlite

import (
	"context"
	"time"
)

// AcquireDeviceLock claims a cross-process lease on a device: it succeeds if
// no lease exists, the existing lease has expired, or the existing lease is
// already held by the same owner (reentrant — an owner can renew its own
// lease without contention). Returns false if a different owner holds a
// live lease.
func (s *Store) AcquireDeviceLock(ctx context.Context, deviceID int64, owner string, ttl time.Duration) (bool, error) {
	acquiredAt := time.Now().UTC()
	expiresAt := acquiredAt.Add(ttl)
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO device_locks (device_id, owner, acquired_at, expires_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(device_id) DO UPDATE SET
			owner = excluded.owner,
			acquired_at = excluded.acquired_at,
			expires_at = excluded.expires_at
		WHERE device_locks.expires_at < excluded.acquired_at OR device_locks.owner = excluded.owner`,
		deviceID, owner, acquiredAt.Format(time.RFC3339), expiresAt.Format(time.RFC3339))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// ReleaseDeviceLock drops a device's lease, but only if owner still holds
// it — so a lease that already expired and was taken over by someone else
// isn't yanked out from under them.
func (s *Store) ReleaseDeviceLock(ctx context.Context, deviceID int64, owner string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM device_locks WHERE device_id = ? AND owner = ?`, deviceID, owner)
	return err
}
