package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

// CreateCampaign inserts a draft campaign.
func (s *Store) CreateCampaign(ctx context.Context, c domain.UpdateCampaign) (int64, error) {
	if err := s.RequireExplicitGroup(ctx, c.CanaryGroupID); err != nil {
		return 0, err
	}
	// No default chain: an empty channel means "leave each device on the one
	// it is already configured for". Coercing it to stable here would switch
	// every long-term router in the campaign, on the path that reboots them.
	if c.State == "" {
		c.State = domain.CampaignDraft
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO update_campaigns
		   (name, target_version, channel, state, canary_group_id, soak_minutes, batch_size, upgrade_firmware, created_at, firmware_target, transition_from_channel, transition_from_version, manual_firmware_reboot, check_config_after_update)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.Name, c.TargetVersion, c.Channel, c.State, nullID(c.CanaryGroupID),
		c.SoakMinutes, c.BatchSize, c.UpgradeFirmware, now(), c.FirmwareTarget, c.TransitionFromChannel, c.TransitionFromVersion, c.ManualFirmwareReboot, c.CheckConfigAfterUpdate)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

const campCols = `id, name, target_version, channel, state, COALESCE(canary_group_id, 0),
	soak_minutes, batch_size, upgrade_firmware, created_at, COALESCE(approved_by, ''), firmware_target, transition_from_channel, transition_from_version, manual_firmware_reboot, check_config_after_update`

func scanCampaign(row interface{ Scan(...any) error }) (domain.UpdateCampaign, error) {
	var c domain.UpdateCampaign
	var created string
	err := row.Scan(&c.ID, &c.Name, &c.TargetVersion, &c.Channel, &c.State,
		&c.CanaryGroupID, &c.SoakMinutes, &c.BatchSize, &c.UpgradeFirmware, &created, &c.ApprovedBy, &c.FirmwareTarget, &c.TransitionFromChannel, &c.TransitionFromVersion, &c.ManualFirmwareReboot, &c.CheckConfigAfterUpdate)
	if err != nil {
		return c, err
	}
	c.CreatedAt, _ = time.Parse(time.RFC3339, created)
	return c, nil
}

// GetCampaign fetches one campaign.
func (s *Store) GetCampaign(ctx context.Context, id int64) (domain.UpdateCampaign, error) {
	return scanCampaign(s.db.QueryRowContext(ctx, `SELECT `+campCols+` FROM update_campaigns WHERE id = ?`, id))
}

// ListCampaigns returns all campaigns, newest first.
func (s *Store) ListCampaigns(ctx context.Context) ([]domain.UpdateCampaign, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+campCols+` FROM update_campaigns ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.UpdateCampaign
	for rows.Next() {
		c, err := scanCampaign(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// SetCampaignState updates a campaign's state. An abort is sticky: a
// running campaign's own progress updates (canary/rolling/done) never
// overwrite "aborted", so an operator's abort can't be lost to a race with
// the runner.
// SetCampaignState reports whether the write APPLIED. The statement
// deliberately refuses to move an aborted campaign, and a refusal is not an
// error — but it is also not a recorded state, and a caller that cannot tell
// the two apart will claim a campaign reached a state it never reached.
func (s *Store) SetCampaignState(ctx context.Context, id int64, state domain.CampaignState) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE update_campaigns SET state = ? WHERE id = ? AND state != 'aborted'`, state, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// AbortCampaign atomically marks a campaign aborted unless it already
// finished (or was already aborted). Returns whether the transition happened.
func (s *Store) AbortCampaign(ctx context.Context, id int64) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE update_campaigns SET state = 'aborted' WHERE id = ? AND state NOT IN ('done', 'aborted')`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ResetFailedCampaignDevices returns a campaign's failed device slots to
// pending (clearing their errors) so a resumed run retries them.
func (s *Store) ResetFailedCampaignDevices(ctx context.Context, campaignID int64) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE update_campaign_devices SET state = 'pending', error = '', last_stage = ''
		 WHERE campaign_id = ? AND state = 'failed'`, campaignID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// AddCampaignDevice adds a device slot to a campaign.
func (s *Store) AddCampaignDevice(ctx context.Context, cd domain.CampaignDevice) error {
	if cd.State == "" {
		cd.State = domain.CDPending
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO update_campaign_devices (campaign_id, device_id, wave, state, from_version, to_version)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		cd.CampaignID, cd.DeviceID, cd.Wave, cd.State, cd.FromVersion, cd.ToVersion)
	return err
}

// SetCampaignDevice updates a device's campaign state, version, and error.
func (s *Store) SetCampaignDevice(ctx context.Context, campaignID, deviceID int64, state domain.CampaignDeviceState, toVersion, errMsg string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE update_campaign_devices SET state = ?, to_version = CASE WHEN firmware_target = '' THEN ? ELSE to_version END, error = ?,
		 last_stage = CASE WHEN ? IN ('prebackup','installing','verifying','firmware') THEN ? ELSE last_stage END
		 WHERE campaign_id = ? AND device_id = ?`,
		state, toVersion, errMsg, state, state, campaignID, deviceID)
	return err
}

// CampaignDevices returns a campaign's device slots ordered by wave then id.
func (s *Store) CampaignDevices(ctx context.Context, campaignID int64) ([]domain.CampaignDevice, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT campaign_id, device_id, wave, state, from_version, to_version, error, firmware_version, last_stage, firmware_target, firmware_staged, config_refresh_state, config_refresh_error
		 FROM update_campaign_devices WHERE campaign_id = ? ORDER BY wave, device_id`, campaignID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.CampaignDevice
	for rows.Next() {
		var cd domain.CampaignDevice
		if err := rows.Scan(&cd.CampaignID, &cd.DeviceID, &cd.Wave, &cd.State,
			&cd.FromVersion, &cd.ToVersion, &cd.Error, &cd.FirmwareVersion, &cd.LastStage, &cd.FirmwareTarget, &cd.FirmwareStaged, &cd.ConfigRefreshState, &cd.ConfigRefreshError); err != nil {
			return nil, err
		}
		out = append(out, cd)
	}
	return out, rows.Err()
}

// RecordCampaignFirmware stores only a boot version verified by a live read.
func (s *Store) RecordCampaignFirmware(ctx context.Context, campaignID, deviceID int64, version string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `UPDATE update_campaign_devices SET firmware_version = ? WHERE campaign_id = ? AND device_id = ?`, version, campaignID, deviceID); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE devices SET firmware_last_known = '', firmware_current = ?, firmware_available = ? WHERE id = ?`, version, version, deviceID); err != nil {
		return err
	}
	return tx.Commit()
}

// BeginCampaignFirmware persists the write intent and a resumable campaign state
// before the router command. A repeated intent must never authorize another write.
func (s *Store) BeginCampaignFirmware(ctx context.Context, campaignID, deviceID int64, osVersion, target string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE update_campaigns SET state = 'awaiting_reboot' WHERE id = ? AND state NOT IN ('aborted','done')`, campaignID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("campaign is no longer active")
	}
	res, err = tx.ExecContext(ctx, `UPDATE update_campaign_devices SET firmware_target = ?, firmware_staged = 0, state = 'awaiting_reboot', last_stage = 'firmware', to_version = ?, error = '' WHERE campaign_id = ? AND device_id = ? AND firmware_target = ''`, target, osVersion, campaignID, deviceID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("firmware intent already exists or device is missing")
	}
	return tx.Commit()
}

func (s *Store) AcknowledgeCampaignFirmware(ctx context.Context, campaignID, deviceID int64) error {
	res, err := s.db.ExecContext(ctx, `UPDATE update_campaign_devices SET firmware_staged = 1 WHERE campaign_id = ? AND device_id = ? AND firmware_target != ''`, campaignID, deviceID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("firmware intent missing")
	}
	return nil
}

func (s *Store) CampaignFirmwareIntent(ctx context.Context, campaignID, deviceID int64) (target, osVersion string, staged bool, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT firmware_target, to_version, firmware_staged FROM update_campaign_devices WHERE campaign_id = ? AND device_id = ?`, campaignID, deviceID).Scan(&target, &osVersion, &staged)
	return
}

func (s *Store) CampaignDevicesPage(ctx context.Context, campaignID int64, limit, offset int) ([]domain.CampaignDevice, int, error) {
	return pageList(ctx, s, `SELECT COUNT(*) FROM update_campaign_devices WHERE campaign_id = ?`,
		`SELECT campaign_id, device_id, wave, state, from_version, to_version, error, firmware_version, last_stage, firmware_target, firmware_staged, config_refresh_state, config_refresh_error FROM update_campaign_devices WHERE campaign_id = ? ORDER BY wave, device_id LIMIT ? OFFSET ?`,
		func(row interface{ Scan(...any) error }) (domain.CampaignDevice, error) {
			var d domain.CampaignDevice
			err := row.Scan(&d.CampaignID, &d.DeviceID, &d.Wave, &d.State, &d.FromVersion, &d.ToVersion, &d.Error, &d.FirmwareVersion, &d.LastStage, &d.FirmwareTarget, &d.FirmwareStaged, &d.ConfigRefreshState, &d.ConfigRefreshError)
			return d, err
		}, limit, offset, campaignID)
}

// GroupByName returns a device group id by name (0 if absent).
func (s *Store) GroupByName(ctx context.Context, name string) (int64, error) {
	var id int64
	err := s.db.QueryRowContext(ctx, `SELECT id FROM device_groups WHERE name = ?`, name).Scan(&id)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	return id, err
}

// GroupDeviceIDs returns the device ids in a group.
func (s *Store) GroupDeviceIDs(ctx context.Context, groupID int64) (map[int64]bool, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT device_id FROM effective_group_members WHERE group_id = ?`, groupID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]bool{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}
