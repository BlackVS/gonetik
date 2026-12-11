package recoveryexport

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"

	"github.com/BlackVS/gonetik/internal/config"
	"github.com/BlackVS/gonetik/internal/secret"
)

// verifyPreparedHold reads the normalized database; it never normalizes again.
func (r *Reader) verifyPreparedHold(ctx context.Context, want InstanceNormalizationReport) error {
	tx, err := r.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var held int
	if tx.QueryRowContext(ctx, `SELECT held FROM maintenance_hold WHERE id=1`).Scan(&held) != nil || held != 1 {
		return errors.New("prepared maintenance hold is absent")
	}
	for _, query := range []string{
		`SELECT EXISTS(SELECT 1 FROM job_definitions WHERE enabled!=0)`,
		`SELECT EXISTS(SELECT 1 FROM job_runs WHERE state IN ('queued','running'))`,
		`SELECT EXISTS(SELECT 1 FROM update_campaigns WHERE state IN ('canary','canary_soak','rolling'))`,
		`SELECT EXISTS(SELECT 1 FROM change_plans WHERE state IN ('applying','rolling_back'))`,
		`SELECT EXISTS(SELECT 1 FROM backup_alerts WHERE routed=0 OR lease_owner!='' OR lease_until!='')`,
		`SELECT EXISTS(SELECT 1 FROM backup_alert_deliveries WHERE delivery_state IN ('pending','sending') OR lease_owner!='' OR lease_until!='')`,
		`SELECT EXISTS(SELECT 1 FROM s3_alerts WHERE delivery_state IN ('pending','sending') OR lease_owner!='' OR lease_until!=0)`,
		`SELECT EXISTS(SELECT 1 FROM s3_monitoring WHERE enabled!=0 OR alerts!=0 OR next_at!=0 OR lease_token!='' OR lease_until!=0)`,
		`SELECT EXISTS(SELECT 1 FROM device_locks) OR EXISTS(SELECT 1 FROM campaign_locks) OR EXISTS(SELECT 1 FROM backup_alert_destination_delays)`,
		`SELECT EXISTS(SELECT 1 FROM external_copies WHERE fence!='')`,
		`SELECT EXISTS(SELECT 1 FROM users WHERE typeof(session_epoch)!='integer' OR session_epoch<=0)`,
		`SELECT EXISTS(SELECT 1 FROM api_tokens WHERE expires_at IS NULL OR expires_at!='1970-01-01T00:00:00Z')`,
	} {
		var invalid bool
		if tx.QueryRowContext(ctx, query).Scan(&invalid) != nil || invalid {
			return errors.New("prepared recovery controls are not held")
		}
	}
	var raw []byte
	if tx.QueryRowContext(ctx, `SELECT CASE WHEN length(CAST(detail AS BLOB))<=1048576 THEN detail ELSE NULL END FROM audit_log WHERE action=? AND json_extract(detail,'$.operation_id')=? ORDER BY id DESC LIMIT 1`, instanceNormalizationAction, want.OperationID).Scan(&raw) != nil {
		return errors.New("missing normalization evidence")
	}
	var saved InstanceNormalizationReport
	if json.Unmarshal(raw, &saved) != nil || saved.Version != 1 || !instanceHex(saved.OperationID, 32) || !instanceHex(saved.SnapshotID, 32) || saved.Reason != instanceRecoveryReason || !reflect.DeepEqual(saved, want) {
		return errors.New("normalization evidence differs")
	}
	var sealed []byte
	if tx.QueryRowContext(ctx, `SELECT CASE WHEN length(sealed)<=1048576 THEN sealed ELSE NULL END FROM notification_settings WHERE id=1`).Scan(&sealed) != nil {
		return errors.New("missing normalized notification settings")
	}
	body, err := r.box.Open(sealed, secret.NotificationSettingsAAD())
	if err != nil {
		return errors.New("invalid normalized notification settings")
	}
	defer clear(body)
	var settings config.Notifications
	if !decodeCertificateJSON(body, &settings) || settings.BackupAlerts || settings.BackupOverdue || settings.Email.Enabled || settings.Telegram.Enabled {
		return errors.New("normalized notifications remain enabled")
	}
	return tx.Commit()
}
