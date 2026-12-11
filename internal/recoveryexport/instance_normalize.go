package recoveryexport

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"math"
	"time"

	"github.com/BlackVS/gonetik/internal/config"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

const instanceNormalizationAction = "instance.recovery_normalized"
const instanceRecoveryReason = "Whole-service recovery: previous router outcome is unknown; reconcile before further work."

type InstanceNormalizationReport struct {
	Version     int              `json:"version"`
	OperationID string           `json:"operation_id"`
	SnapshotID  string           `json:"snapshot_id"`
	At          string           `json:"at"`
	Reason      string           `json:"reason"`
	Changes     map[string]int64 `json:"changes"`
}

// NormalizeInstanceDatabase mutates only a caller-owned DERIVED database. The
// caller must first authenticate the complete archive, preserve original staging,
// gate the derived workspace and exclude all other users of that workspace.
// This function neither opens files nor grants a bypass of ordinary state access.
// Its transaction includes the replay report; an ambiguous commit is retried with
// the same identities. Host configuration and typed paths need separate handling.
func NormalizeInstanceDatabase(ctx context.Context, db *sql.DB, box *secret.Box, operationID, snapshotID string) (report InstanceNormalizationReport, err error) {
	defer func() {
		if err != nil {
			err = errors.Join(err, ctx.Err())
		}
	}()
	if db == nil || box == nil || !instanceHex(operationID, 32) || !instanceHex(snapshotID, 32) {
		return report, errors.New("normalization requires a derived database, existing master key and operation/snapshot identities")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return report, errors.New("cannot begin recovery normalization")
	}
	defer tx.Rollback()
	// Acquire the SQLite writer boundary before reading the replay marker.
	if _, err = tx.ExecContext(ctx, `UPDATE maintenance_hold SET held=held WHERE id=1`); err != nil {
		return report, errors.New("cannot acquire recovery normalization writer")
	}
	if err = sqlite.CheckRecoverySchema(ctx, tx); err != nil {
		return report, err
	}
	// Verify the key on every invocation, including replay with no saved settings.
	var sealed []byte
	if err = tx.QueryRowContext(ctx, `SELECT sealed_seed FROM instance_signing_key WHERE id=1 AND length(sealed_seed)<=4096`).Scan(&sealed); err != nil {
		return report, errors.New("normalization requires an existing signing identity")
	}
	if _, err = sqlite.InstanceSigningPublicKeyFromSealed(box, sealed); err != nil {
		return report, errors.New("recovery master key does not authenticate the signing identity")
	}
	var existing string
	err = tx.QueryRowContext(ctx, `SELECT CASE WHEN length(detail)<=1048576 THEN detail ELSE NULL END FROM audit_log WHERE action=? AND json_extract(detail,'$.operation_id')=? ORDER BY id DESC LIMIT 1`, instanceNormalizationAction, operationID).Scan(&existing)
	if err == nil {
		if json.Unmarshal([]byte(existing), &report) != nil || report.Version != 1 || report.OperationID != operationID || report.SnapshotID != snapshotID || report.Changes == nil {
			return InstanceNormalizationReport{}, errors.New("normalization replay report does not match this operation")
		}
		return report, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return report, errors.New("cannot read normalization replay report")
	}
	var invalid bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE typeof(session_epoch)!='integer' OR session_epoch<0 OR session_epoch>=?)`, int64(math.MaxInt64)).Scan(&invalid); err != nil || invalid {
		return report, errors.New("invalid or exhausted user session epoch")
	}
	var held int
	if err = tx.QueryRowContext(ctx, `SELECT held FROM maintenance_hold WHERE id=1`).Scan(&held); err != nil || (held != 0 && held != 1) {
		return report, errors.New("invalid maintenance hold")
	}
	at := time.Now().UTC().Format(time.RFC3339)
	report = InstanceNormalizationReport{Version: 1, OperationID: operationID, SnapshotID: snapshotID, At: at, Reason: instanceRecoveryReason, Changes: map[string]int64{}}
	if err = normalizeInstanceNotifications(ctx, tx, box); err != nil {
		return InstanceNormalizationReport{}, err
	}
	report.Changes["notification_settings"] = 1
	steps := []struct {
		name, query string
		args        []any
	}{
		{"job_definitions", `UPDATE job_definitions SET enabled=0 WHERE enabled!=0`, nil},
		{"job_runs", `UPDATE job_runs SET state='cancelled',finished_at=?,next_attempt_at=NULL,error=CASE WHEN error='' THEN ? ELSE error||char(10)||? END WHERE state IN ('queued','running')`, []any{at, instanceRecoveryReason, instanceRecoveryReason}},
		{"campaigns", `UPDATE update_campaigns SET state='paused' WHERE state IN ('canary','canary_soak','rolling')`, nil},
		{"plan_reports", `INSERT INTO audit_log(at,actor,action,detail,mutating) SELECT ?,'recovery','instance.recovery_plan_interrupted',json_object('operation_id',?,'plan_id',id,'prior_state',state,'reason',?),1 FROM change_plans WHERE state IN ('applying','rolling_back')`, []any{at, operationID, instanceRecoveryReason}},
		{"plans", `UPDATE change_plans SET state='failed' WHERE state IN ('applying','rolling_back')`, nil},
		{"backup_alerts", `UPDATE backup_alerts SET delivery_state='cancelled',routed=1,next_attempt_at='',delivery_error=CASE WHEN delivery_error='' THEN ? ELSE delivery_error||char(10)||? END WHERE routed=0`, []any{instanceRecoveryReason, instanceRecoveryReason}},
		{"backup_deliveries", `UPDATE backup_alert_deliveries SET delivery_state='cancelled',next_attempt_at='',delivery_error=CASE WHEN delivery_error='' THEN ? ELSE delivery_error||char(10)||? END WHERE delivery_state IN ('pending','sending')`, []any{instanceRecoveryReason, instanceRecoveryReason}},
		{"backup_alert_leases", `UPDATE backup_alerts SET lease_owner='',lease_until='' WHERE lease_owner!='' OR lease_until!=''`, nil},
		{"backup_delivery_leases", `UPDATE backup_alert_deliveries SET lease_owner='',lease_until='' WHERE lease_owner!='' OR lease_until!=''`, nil},
		{"s3_alerts", `UPDATE s3_alerts SET delivery_state='cancelled',next_at=0 WHERE delivery_state IN ('pending','sending')`, nil},
		{"s3_alert_leases", `UPDATE s3_alerts SET lease_owner='',lease_until=0 WHERE lease_owner!='' OR lease_until!=0`, nil},
		{"s3_monitoring", `UPDATE s3_monitoring SET enabled=0,alerts=0,next_at=0,lease_token='',lease_until=0 WHERE enabled!=0 OR alerts!=0 OR next_at!=0 OR lease_token!='' OR lease_until!=0`, nil},
		{"device_locks", `DELETE FROM device_locks`, nil},
		{"campaign_locks", `DELETE FROM campaign_locks`, nil},
		{"security_feed_leases", `UPDATE security_feed_state SET lease_token='',lease_until=''`, nil},
		{"security_refresh_lock", `DELETE FROM security_refresh_lock`, nil},
		{"security_delivery_leases", `UPDATE security_deliveries SET lease_token='',lease_until=''`, nil},
		{"destination_delays", `DELETE FROM backup_alert_destination_delays`, nil},
		{"external_copy_fences", `UPDATE external_copies SET fence='' WHERE fence!=''`, nil},
		{"user_sessions", `UPDATE users SET session_epoch=session_epoch+1,updated_at=?`, []any{at}},
		{"api_tokens", `UPDATE api_tokens SET expires_at='1970-01-01T00:00:00Z' WHERE expires_at IS NULL OR expires_at!='1970-01-01T00:00:00Z'`, nil},
		{"maintenance_hold", `UPDATE maintenance_hold SET held=1,updated_at=?,updated_by='recovery' WHERE id=1`, []any{at}},
	}
	for _, step := range steps {
		result, e := tx.ExecContext(ctx, step.query, step.args...)
		if e != nil {
			return InstanceNormalizationReport{}, errors.New("recovery normalization failed at " + step.name)
		}
		n, e := result.RowsAffected()
		if e != nil {
			return InstanceNormalizationReport{}, errors.New("cannot count recovery changes")
		}
		report.Changes[step.name] = n
	}
	body, err := json.Marshal(report)
	if err != nil {
		return InstanceNormalizationReport{}, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO audit_log(at,actor,action,detail,mutating) VALUES (?,'recovery',?,?,1)`, at, instanceNormalizationAction, string(body)); err != nil {
		return InstanceNormalizationReport{}, errors.New("cannot save normalization report")
	}
	if err = ctx.Err(); err != nil {
		return InstanceNormalizationReport{}, err
	}
	if err = tx.Commit(); err != nil {
		return InstanceNormalizationReport{}, errors.New("normalization commit not confirmed; retry with the same operation identity")
	}
	return report, nil
}

func normalizeInstanceNotifications(ctx context.Context, tx *sql.Tx, box *secret.Box) error {
	var revision int64
	var sealed []byte
	err := tx.QueryRowContext(ctx, `SELECT revision,CASE WHEN length(sealed)<=1048576 THEN sealed ELSE NULL END FROM notification_settings WHERE id=1`).Scan(&revision, &sealed)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return errors.New("cannot read notification settings")
	}
	var settings config.Notifications
	if err == nil {
		if revision <= 0 || revision == math.MaxInt64 {
			return errors.New("invalid notification settings revision")
		}
		body, e := box.Open(sealed, secret.NotificationSettingsAAD())
		if e != nil {
			return errors.New("cannot authenticate notification settings")
		}
		defer clear(body)
		if !bytes.HasPrefix(bytes.TrimSpace(body), []byte("{")) {
			return errors.New("notification settings must be an object")
		}
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		if dec.Decode(&settings) != nil || dec.Decode(new(any)) != io.EOF {
			return errors.New("cannot decode notification settings")
		}
	}
	settings.BackupAlerts = false
	settings.BackupOverdue = false
	settings.SecurityAlerts = false
	settings.Email.Enabled = false
	settings.Telegram.Enabled = false
	body, err := json.Marshal(settings)
	if err != nil {
		return errors.New("cannot encode disabled notifications")
	}
	defer clear(body)
	sealed, err = box.Seal(body, secret.NotificationSettingsAAD())
	if err != nil {
		return errors.New("cannot seal disabled notifications")
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO notification_settings(id,revision,sealed) VALUES(1,?,?) ON CONFLICT(id) DO UPDATE SET revision=excluded.revision,sealed=excluded.sealed`, revision+1, sealed); err != nil {
		return errors.New("cannot disable saved notifications")
	}
	return nil
}
