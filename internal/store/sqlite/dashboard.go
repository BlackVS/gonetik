package sqlite

import (
	"context"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

// DashboardStats is the fleet-summary aggregate behind GET /dashboard: enough
// for a landing page in one round trip, cheap enough to recompute per request.
type DashboardStats struct {
	BackupCoverage []DeviceBackupCoverage `json:"backup_coverage"`
	CoverageAt     time.Time              `json:"coverage_at"`
	Devices        struct {
		Total       int `json:"total"`
		Up          int `json:"up"`
		Unreachable int `json:"unreachable"`
		Unknown     int `json:"unknown"`
		AuthFailed  int `json:"auth_failed"`
	} `json:"devices"`
	// BackupAge buckets devices by their latest successful config export check.
	BackupAge struct {
		Fresh24h int `json:"fresh_24h"`
		Fresh72h int `json:"fresh_72h"` // older than 24h, within 72h
		Older    int `json:"older"`
		Never    int `json:"never"`
	} `json:"backup_age"`
	Runs struct {
		Failed24h int `json:"failed_24h"`
		Queued    int `json:"queued"`
		Running   int `json:"running"`
	} `json:"runs"`
	UpdatesAvailable int                     `json:"updates_available"`
	ActiveCampaigns  []domain.UpdateCampaign `json:"active_campaigns"`
	ActiveChanges    []domain.ChangePlan     `json:"active_changes"`
}

// DashboardStats aggregates the fleet summary.
func (s *Store) DashboardStats(ctx context.Context) (DashboardStats, error) {
	var out DashboardStats

	rows, err := s.db.QueryContext(ctx, `SELECT status, COUNT(*) FROM devices GROUP BY status`)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var status string
		var n int
		if err := rows.Scan(&status, &n); err != nil {
			rows.Close()
			return out, err
		}
		out.Devices.Total += n
		switch domain.DeviceStatus(status) {
		case domain.StatusUp:
			out.Devices.Up = n
		case domain.StatusUnreachable:
			out.Devices.Unreachable = n
		case domain.StatusAuthFailed:
			out.Devices.AuthFailed = n
		default:
			out.Devices.Unknown += n
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return out, err
	}
	rows.Close()

	// Latest successful check per device, bucketed. checked_at is RFC3339 (UTC), so
	// string comparison against cutoffs is chronological.
	now := time.Now().UTC()
	cut24 := now.Add(-24 * time.Hour).Format(time.RFC3339)
	cut72 := now.Add(-72 * time.Hour).Format(time.RFC3339)
	if err := s.db.QueryRowContext(ctx, `
		WITH latest AS (
			SELECT d.id, (SELECT MAX(cs.checked_at) FROM config_snapshots cs WHERE cs.device_id = d.id) AS at
			FROM devices d
		)
		SELECT
			COALESCE(SUM(at IS NOT NULL AND at >= ?), 0),
			COALESCE(SUM(at IS NOT NULL AND at < ? AND at >= ?), 0),
			COALESCE(SUM(at IS NOT NULL AND at < ?), 0),
			COALESCE(SUM(at IS NULL), 0)
		FROM latest`, cut24, cut24, cut72, cut72).Scan(
		&out.BackupAge.Fresh24h, &out.BackupAge.Fresh72h, &out.BackupAge.Older, &out.BackupAge.Never); err != nil {
		return out, err
	}

	if err := s.db.QueryRowContext(ctx, `
		SELECT
			COALESCE(SUM(state = ? AND finished_at >= ?), 0),
			COALESCE(SUM(state = ?), 0),
			COALESCE(SUM(state = ?), 0)
		FROM job_runs`,
		domain.JobFailed, cut24, domain.JobQueued, domain.JobRunning).Scan(
		&out.Runs.Failed24h, &out.Runs.Queued, &out.Runs.Running); err != nil {
		return out, err
	}

	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM devices WHERE `+deviceUpdateEligible).Scan(&out.UpdatesAvailable); err != nil {
		return out, err
	}

	camps, err := s.ListCampaigns(ctx)
	if err != nil {
		return out, err
	}
	for _, c := range camps {
		if c.State != domain.CampaignDone && c.State != domain.CampaignAborted && c.State != domain.CampaignDraft {
			out.ActiveCampaigns = append(out.ActiveCampaigns, c)
		}
	}
	plans, err := s.ListChangePlans(ctx)
	if err != nil {
		return out, err
	}
	for _, p := range plans {
		if p.State == domain.ChangeApplying || p.State == domain.ChangePreviewed {
			out.ActiveChanges = append(out.ActiveChanges, p)
		}
	}
	out.CoverageAt = now
	out.BackupCoverage, err = s.BackupCoverage(ctx, now)
	return out, err
}
