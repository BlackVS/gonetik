package sqlite

import (
	"context"
	"database/sql"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

// CampaignProgressPage reads the handoff and its ownership from one snapshot.
// Separate reads could pair an old awaiting row with a released runner lease.
func (s *Store) CampaignProgressPage(ctx context.Context, id int64, limit, offset int) (camp domain.UpdateCampaign, devices []domain.CampaignDevice, total int, running bool, err error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return
	}
	defer tx.Rollback()
	camp, err = scanCampaign(tx.QueryRowContext(ctx, `SELECT `+campCols+` FROM update_campaigns WHERE id = ?`, id))
	if err != nil {
		return
	}
	err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM update_campaign_devices WHERE campaign_id = ?`, id).Scan(&total)
	if err != nil {
		return
	}
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM campaign_locks WHERE campaign_id = ? AND expires_at > ?)`, id, time.Now().UTC().Format(campaignLockTime)).Scan(&running)
	if err != nil {
		return
	}
	rows, err := tx.QueryContext(ctx, `SELECT campaign_id, device_id, wave, state, from_version, to_version, error, firmware_version, last_stage, firmware_target, firmware_staged, config_refresh_state, config_refresh_error FROM update_campaign_devices WHERE campaign_id = ? ORDER BY wave, device_id LIMIT ? OFFSET ?`, id, limit, offset)
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var d domain.CampaignDevice
		err = rows.Scan(&d.CampaignID, &d.DeviceID, &d.Wave, &d.State, &d.FromVersion, &d.ToVersion, &d.Error, &d.FirmwareVersion, &d.LastStage, &d.FirmwareTarget, &d.FirmwareStaged, &d.ConfigRefreshState, &d.ConfigRefreshError)
		if err != nil {
			return
		}
		devices = append(devices, d)
	}
	err = rows.Err()
	return
}
