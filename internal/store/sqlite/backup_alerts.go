package sqlite

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

// BackupAlert contains safe notification metadata and durable delivery status.
type BackupAlert struct {
	ID            int64      `json:"id"`
	EventID       string     `json:"event_id"`
	DeviceID      int64      `json:"device_id"`
	DefinitionID  int64      `json:"definition_id"`
	RunID         int64      `json:"run_id"`
	Type          string     `json:"type"`
	BackupType    string     `json:"backup_type"`
	Device        string     `json:"device"`
	At            time.Time  `json:"at"`
	LastSuccess   time.Time  `json:"last_success"`
	DueAt         *time.Time `json:"due_at,omitempty"`
	Reason        string     `json:"reason"`
	DeliveryState string     `json:"delivery_state"`
	Attempts      int        `json:"attempts"`
	DeliveryError string     `json:"delivery_error,omitempty"`
}

// FinishBackupRun commits the terminal run and its alert transition together.
// Requeues never reach this method. Existing terminal rows cannot emit twice.
func (s *Store) FinishBackupRun(ctx context.Context, id int64, state domain.JobState, output, errMsg, reason string) error {
	if state != domain.JobFailed && state != domain.JobSucceeded {
		return fmt.Errorf("backup alert requires a terminal success or failure")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	at := now()
	result, err := tx.ExecContext(ctx, `UPDATE job_runs SET state = ?, finished_at = ?, output = ?, error = ? WHERE id = ? AND state = 'running'`, state, at, output, errMsg, id)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return tx.Commit()
	}
	var deviceID, defID int64
	var device, kind, params string
	err = tx.QueryRowContext(ctx, `SELECT r.device_id, r.definition_id, d.name, r.kind, j.params FROM job_runs r
 JOIN devices d ON d.id = r.device_id JOIN job_definitions j ON j.id = r.definition_id
 WHERE r.id = ? AND r.kind IN ('config_backup', 'binary_backup')`, id).Scan(&deviceID, &defID, &device, &kind, &params)
	if errors.Is(err, sql.ErrNoRows) {
		return tx.Commit()
	}
	if err != nil {
		return err
	}
	// Seed the prior success for an existing schedule when alerts are first enabled.
	_, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO backup_alert_state(device_id, definition_id, last_success)
 VALUES (?, ?, COALESCE((SELECT MAX(finished_at) FROM job_runs WHERE device_id = ? AND definition_id = ? AND state = 'succeeded' AND id != ?), ''))`, deviceID, defID, deviceID, defID, id)
	if err != nil {
		return err
	}
	var wasFailed bool
	var lastSuccess string
	if err = tx.QueryRowContext(ctx, `SELECT failed, last_success FROM backup_alert_state WHERE device_id = ? AND definition_id = ?`, deviceID, defID).Scan(&wasFailed, &lastSuccess); err != nil {
		return err
	}
	failed := state == domain.JobFailed
	if !failed {
		lastSuccess = at
	}
	if _, err = tx.ExecContext(ctx, `UPDATE backup_alert_state SET failed = ?, last_success = ? WHERE device_id = ? AND definition_id = ?`, failed, lastSuccess, deviceID, defID); err != nil {
		return err
	}
	if failed == wasFailed {
		return tx.Commit()
	}
	backupType := "binary"
	if kind == string(domain.JobConfigBackup) {
		backupType = "plain"
		var p map[string]string
		if err = json.Unmarshal([]byte(params), &p); err != nil {
			return err
		}
		if p["sensitive"] == "true" {
			backupType = "sensitive"
		}
	}
	eventType := "backup_failed"
	if !failed {
		eventType = "backup_recovered"
		reason = "Backup succeeded after a recorded backup alert."
	}
	// Only fixed reason codes enter the outbox, never an error string supplied by a driver.
	if failed {
		switch reason {
		case "unreachable":
			reason = "Cannot reach the device. Check connectivity, SSH access and the run details."
		case "timeout":
			reason = "Backup timed out. Check device availability and the run details."
		default:
			reason = "Backup failed. Inspect the referenced run in Jobs for the cause."
		}
	}
	atTime, _ := time.Parse(time.RFC3339, at)
	successTime, _ := time.Parse(time.RFC3339, lastSuccess)
	err = insertBackupAlert(ctx, tx, BackupAlert{DeviceID: deviceID, DefinitionID: defID, RunID: id, Type: eventType, BackupType: backupType, Device: device, At: atTime, LastSuccess: successTime, Reason: reason})
	if err != nil {
		return err
	}
	return tx.Commit()
}

func insertBackupAlert(ctx context.Context, tx *sql.Tx, a BackupAlert) error {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return err
	}
	success, due := "", ""
	if !a.LastSuccess.IsZero() {
		success = a.LastSuccess.UTC().Format(time.RFC3339)
	}
	if a.DueAt != nil {
		due = a.DueAt.UTC().Format(time.RFC3339)
	}
	at := a.At.UTC().Format(time.RFC3339)
	_, err := tx.ExecContext(ctx, `INSERT INTO backup_alerts(event_id, device_id, definition_id, run_id, event_type, backup_type, device_name, created_at, last_success, reason, next_attempt_at, due_at)
 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, hex.EncodeToString(random[:]), a.DeviceID, a.DefinitionID, a.RunID, a.Type, a.BackupType, a.Device, at, success, a.Reason, at, due)
	return err
}

func scanBackupAlert(row interface{ Scan(...any) error }, extra ...any) (BackupAlert, error) {
	var a BackupAlert
	var at, success, due string
	targets := []any{&a.ID, &a.EventID, &a.DeviceID, &a.DefinitionID, &a.RunID, &a.Type, &a.BackupType, &a.Device, &at, &success, &a.Reason, &a.DeliveryState, &a.Attempts, &a.DeliveryError, &due}
	err := row.Scan(append(targets, extra...)...)
	a.At, _ = time.Parse(time.RFC3339, at)
	a.LastSuccess, _ = time.Parse(time.RFC3339, success)
	if d, err := time.Parse(time.RFC3339, due); err == nil {
		a.DueAt = &d
	}
	return a, err
}

const BackupAlertMaxAttempts = 3

// ClaimBackupAlert routes new alerts to the legacy webhook and reserves one attempt.
func (s *Store) ClaimBackupAlert(ctx context.Context, owner string, at time.Time) (BackupAlert, error) {
	if err := s.RouteBackupAlerts(ctx, []string{BackupAlertWebhookDestination}); err != nil {
		return BackupAlert{}, err
	}
	d, err := s.ClaimBackupAlertDelivery(ctx, BackupAlertWebhookDestination, owner, at)
	return d.BackupAlert, err
}

// CompleteBackupAlert completes an attempt on the legacy webhook destination.
func (s *Store) CompleteBackupAlert(ctx context.Context, a BackupAlert, owner string, delivered bool, at time.Time) error {
	return s.CompleteBackupAlertDelivery(ctx, BackupAlertDelivery{BackupAlert: a, Destination: BackupAlertWebhookDestination}, owner, delivered, at)
}

// ListBackupAlerts preserves the webhook view, including unrouted pending events.
// Use ListBackupAlertDeliveries to inspect all routed destinations.
func (s *Store) ListBackupAlerts(ctx context.Context, limit int) ([]BackupAlert, error) {
	if limit < 1 || limit > 1000 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+backupAlertMetadataCols+`,
 COALESCE(d.delivery_state, 'pending'), COALESCE(d.attempts, 0), COALESCE(d.delivery_error, ''), a.due_at
 FROM backup_alerts a LEFT JOIN backup_alert_deliveries d ON d.alert_id = a.id AND d.destination = 'webhook'
 WHERE a.routed = 0 OR d.alert_id IS NOT NULL ORDER BY a.id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BackupAlert{}
	for rows.Next() {
		a, err := scanBackupAlert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
