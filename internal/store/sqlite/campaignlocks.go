package sqlite

import (
	"context"
	"time"
)

// AcquireCampaignLock claims or renews a run's cross-process campaign lease.
func (s *Store) AcquireCampaignLock(ctx context.Context, id int64, owner string, ttl time.Duration) (bool, error) {
	now := time.Now().UTC()
	res, err := s.db.ExecContext(ctx, `INSERT INTO campaign_locks (campaign_id, owner, expires_at)
		VALUES (?, ?, ?) ON CONFLICT(campaign_id) DO UPDATE SET
		owner = excluded.owner, expires_at = excluded.expires_at
		WHERE campaign_locks.expires_at < ? OR campaign_locks.owner = excluded.owner`,
		id, owner, now.Add(ttl).Format(campaignLockTime), now.Format(campaignLockTime))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

const campaignLockTime = "2006-01-02T15:04:05.000000000Z"

// Renewal cannot resurrect an expired or released invocation.
func (s *Store) RenewCampaignLock(ctx context.Context, id int64, owner string, ttl time.Duration) (bool, error) {
	now := time.Now().UTC()
	res, err := s.db.ExecContext(ctx, `UPDATE campaign_locks SET expires_at = ?
		WHERE campaign_id = ? AND owner = ? AND expires_at > ?`,
		now.Add(ttl).Format(campaignLockTime), id, owner, now.Format(campaignLockTime))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func (s *Store) OwnsCampaignLock(ctx context.Context, id int64, owner string) (bool, error) {
	var owned bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM campaign_locks
		WHERE campaign_id = ? AND owner = ? AND expires_at > ?)`, id, owner, time.Now().UTC().Format(campaignLockTime)).Scan(&owned)
	return owned, err
}

func (s *Store) ReleaseCampaignLock(ctx context.Context, id int64, owner string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM campaign_locks WHERE campaign_id = ? AND owner = ?`, id, owner)
	return err
}
