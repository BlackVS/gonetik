package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/robfig/cron/v3"
)

func (s *Store) LatestCollectedSnapshot(ctx context.Context, id int64) (int64, error) {
	var snapshotID int64
	err := s.db.QueryRowContext(ctx, `SELECT id FROM config_snapshots WHERE device_id=? ORDER BY collection_sequence DESC,checked_at DESC,id DESC LIMIT 1`, id).Scan(&snapshotID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return snapshotID, err
}

// The next collection deadline is anchored to collection, never to re-evaluation.
func (s *Store) ConfigCheckValidUntil(ctx context.Context, id int64, sensitive bool, collected time.Time) (time.Time, error) {
	until := collected.Add(24 * time.Hour)
	defs, err := s.ListJobDefs(ctx)
	if err != nil {
		return time.Time{}, err
	}
	found := false
	for _, def := range defs {
		if !def.Enabled || def.Kind != domain.JobConfigBackup || (def.Params["sensitive"] == "true") != sensitive {
			continue
		}
		schedule, err := cron.ParseStandard(def.CronExpr)
		if err != nil {
			continue
		}
		if _, interval := schedule.(cron.ConstantDelaySchedule); interval {
			continue
		}
		ids, err := s.ResolveTargets(ctx, def.Targets)
		if err != nil {
			return time.Time{}, err
		}
		for _, target := range ids {
			if target != id {
				continue
			}
			next := schedule.Next(collected.In(time.Local))
			if !next.IsZero() && (!found || next.Before(until)) {
				until = next
				found = true
			}
			break
		}
	}
	return until, nil
}

func (s *Store) RecordConfigCheckAttempt(ctx context.Context, id int64, at time.Time, message string) error {
	if len(message) > 2048 {
		return errors.New("config check attempt message too long")
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO config_check_attempts(device_id,attempted_at,message) VALUES(?,?,?)
 ON CONFLICT(device_id) DO UPDATE SET attempted_at=excluded.attempted_at,message=excluded.message
 WHERE rtrim(excluded.attempted_at,'Z')>=rtrim(config_check_attempts.attempted_at,'Z')`, id, at.UTC().Format("2006-01-02T15:04:05.000000000Z"), message)
	return err
}

func (s *Store) ConfigCheckAttempt(ctx context.Context, id int64) (time.Time, string, error) {
	var at, message string
	err := s.db.QueryRowContext(ctx, `SELECT attempted_at,message FROM config_check_attempts WHERE device_id=?`, id).Scan(&at, &message)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, "", nil
	}
	if err != nil {
		return time.Time{}, "", err
	}
	parsed, err := time.Parse(time.RFC3339Nano, at)
	return parsed, message, err
}

func (s *Store) SetCampaignConfigRefresh(ctx context.Context, campaignID, deviceID int64, state, message string) error {
	if state != "collecting" && state != "succeeded" && state != "failed" {
		return errors.New("invalid config refresh state")
	}
	_, err := s.db.ExecContext(ctx, `UPDATE update_campaign_devices SET config_refresh_state=?,config_refresh_error=? WHERE campaign_id=? AND device_id=? AND state IN ('ok','skipped')`, state, message, campaignID, deviceID)
	return err
}
