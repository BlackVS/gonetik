package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"time"
)

const BackupAlertWebhookDestination = "webhook"
const backupAlertRouteBatch = 100

var backupAlertDestinationPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// BackupAlertDelivery records an independent outcome for an opaque destination ID.
// Destination IDs identify immutable recipients; they must not contain secrets.
type BackupAlertDelivery struct {
	BackupAlert
	Destination string `json:"destination"`
}

// RouteBackupAlerts freezes the destination set for at most 100 unrouted events.
// Call with the entire configured set before claiming any destination. Concurrent
// callers use the first committed set; later calls cannot reroute existing events.
func (s *Store) RouteBackupAlerts(ctx context.Context, destinations []string) error {
	if len(destinations) < 1 || len(destinations) > 16 {
		return fmt.Errorf("backup alerts require between 1 and 16 destinations")
	}
	seen := make(map[string]bool, len(destinations))
	for _, d := range destinations {
		if !backupAlertDestinationPattern.MatchString(d) || seen[d] {
			return fmt.Errorf("backup alert destination IDs must be valid and unique")
		}
		seen[d] = true
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Acquire the SQLite write lock before reading the batch, including when
	// another Store connection is routing concurrently.
	rows, err := tx.QueryContext(ctx, `UPDATE backup_alerts SET routed = 1
 WHERE id IN (SELECT id FROM backup_alerts WHERE routed = 0 ORDER BY id LIMIT ?)
 RETURNING id, created_at`, backupAlertRouteBatch)
	if err != nil {
		return err
	}
	type event struct {
		id int64
		at string
	}
	var events []event
	for rows.Next() {
		var e event
		if err := rows.Scan(&e.id, &e.at); err != nil {
			rows.Close()
			return err
		}
		events = append(events, e)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, e := range events {
		for _, d := range destinations {
			if d == BackupAlertWebhookDestination {
				var kind string
				if err := tx.QueryRowContext(ctx, `SELECT backup_type FROM backup_alerts WHERE id=?`, e.id).Scan(&kind); err != nil {
					return err
				}
				if kind == "external_copy" {
					continue
				}
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO backup_alert_deliveries(alert_id, destination, next_attempt_at, delivery_state, delivery_error)
 VALUES (?, ?, ?, CASE WHEN EXISTS(SELECT 1 FROM notification_channel_state WHERE (channel=? OR ? LIKE channel || ':%') AND (suspended=1 OR cutoff_alert_id>=?)) THEN 'suspended' ELSE 'pending' END,
 CASE WHEN EXISTS(SELECT 1 FROM notification_channel_state WHERE (channel=? OR ? LIKE channel || ':%') AND (suspended=1 OR cutoff_alert_id>=?)) THEN 'Delivery suspended; retained for history.' ELSE '' END)`, e.id, d, e.at, d, d, e.id, d, d, e.id); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

const backupAlertMetadataCols = `a.id, a.event_id, a.device_id, a.definition_id, a.run_id, a.event_type, a.backup_type, a.device_name, a.created_at, a.last_success, a.reason`
const backupAlertDeliveryCols = backupAlertMetadataCols + `, d.delivery_state, d.attempts, d.delivery_error, a.due_at, d.destination`

func scanBackupAlertDelivery(row interface{ Scan(...any) error }) (BackupAlertDelivery, error) {
	var d BackupAlertDelivery
	var err error
	d.BackupAlert, err = scanBackupAlert(row, &d.Destination)
	return d, err
}

// ClaimBackupAlertDelivery reserves one attempt before sending. A crashed sender
// consumes that attempt. Ordering applies within a device/schedule/destination;
// a failing destination does not block another destination's recovery event.
func (s *Store) ClaimBackupAlertDelivery(ctx context.Context, destination, owner string, at time.Time) (BackupAlertDelivery, error) {
	if !backupAlertDestinationPattern.MatchString(destination) || owner == "" {
		return BackupAlertDelivery{}, fmt.Errorf("backup alert claim requires a destination ID and owner")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return BackupAlertDelivery{}, err
	}
	defer tx.Rollback()
	nowText := at.UTC().Format(time.RFC3339)
	_, err = tx.ExecContext(ctx, `UPDATE backup_alert_deliveries SET delivery_state = 'failed', delivery_error = 'delivery outcome unknown after interrupted final attempt', lease_owner = '', lease_until = ''
 WHERE destination = ? AND delivery_state = 'sending' AND lease_until <= ? AND attempts >= ?`, destination, nowText, BackupAlertMaxAttempts)
	if err != nil {
		return BackupAlertDelivery{}, err
	}
	var id int64
	err = tx.QueryRowContext(ctx, `UPDATE backup_alert_deliveries SET delivery_state = 'sending', attempts = attempts + 1, lease_owner = ?, lease_until = ?
 WHERE destination = ? AND alert_id = (
 SELECT d.alert_id FROM backup_alert_deliveries d JOIN backup_alerts a ON a.id = d.alert_id
 WHERE d.destination = ? AND d.attempts < ? AND
 ((d.delivery_state = 'pending' AND d.next_attempt_at <= ?) OR (d.delivery_state = 'sending' AND d.lease_until <= ?))
 AND NOT EXISTS (SELECT 1 FROM backup_alert_destination_delays delay
 WHERE delay.destination = d.destination AND delay.not_before > ?)
 AND NOT EXISTS (SELECT 1 FROM backup_alert_deliveries prior JOIN backup_alerts earlier ON earlier.id = prior.alert_id
 WHERE prior.destination = d.destination AND earlier.device_id = a.device_id AND earlier.definition_id = a.definition_id
 AND earlier.id < a.id AND prior.delivery_state IN ('pending', 'sending'))
 ORDER BY d.alert_id LIMIT 1) RETURNING alert_id`, owner, at.Add(time.Minute).UTC().Format(time.RFC3339), destination, destination, BackupAlertMaxAttempts, nowText, nowText, nowText).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		// Expiring an interrupted final attempt must persist even without a claim.
		if err := tx.Commit(); err != nil {
			return BackupAlertDelivery{}, err
		}
		return BackupAlertDelivery{}, sql.ErrNoRows
	}
	if err != nil {
		return BackupAlertDelivery{}, err
	}
	d, err := scanBackupAlertDelivery(tx.QueryRowContext(ctx, `SELECT `+backupAlertDeliveryCols+`
 FROM backup_alerts a JOIN backup_alert_deliveries d ON d.alert_id = a.id WHERE a.id = ? AND d.destination = ?`, id, destination))
	if err != nil {
		return BackupAlertDelivery{}, err
	}
	return d, tx.Commit()
}

// CompleteBackupAlertDelivery fences a late sender by destination, owner and
// attempt number. It accepts no transport error text that could expose secrets.
func (s *Store) CompleteBackupAlertDelivery(ctx context.Context, d BackupAlertDelivery, owner string, delivered bool, at time.Time) error {
	result := BackupDeliveryRetry
	if delivered {
		result = BackupDeliverySent
	}
	return s.CompleteBackupAlertResult(ctx, d, owner, result, 0, at)
}

// BackupDeliveryResult carries only fixed outcome categories, never peer text.
type BackupDeliveryResult string

const (
	BackupDeliverySent              BackupDeliveryResult = "sent"
	BackupDeliveryRetry             BackupDeliveryResult = "retry"
	BackupDeliveryRejected          BackupDeliveryResult = "rejected"
	BackupDeliveryRateLimited       BackupDeliveryResult = "rate_limited"
	BackupDeliveryRateUnknown       BackupDeliveryResult = "rate_limit_unknown"
	BackupDeliveryAcceptanceUnknown BackupDeliveryResult = "acceptance_unknown"
)

// CompleteBackupAlertResult preserves the same lease fencing and attempt budget
// for native outcomes. Rate delays extend, rather than shorten, normal backoff.
func (s *Store) CompleteBackupAlertResult(ctx context.Context, d BackupAlertDelivery, owner string, result BackupDeliveryResult, retryAfter time.Duration, at time.Time) error {
	state, detail, delay, err := deliveryOutcome(d.Attempts, d.Destination, result, retryAfter)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	updated, err := tx.ExecContext(ctx, `UPDATE backup_alert_deliveries SET delivery_state = ?, delivery_error = ?, next_attempt_at = ?, lease_owner = '', lease_until = ''
 WHERE alert_id = ? AND destination = ? AND delivery_state = 'sending' AND lease_owner = ? AND attempts = ?`,
		state, detail, at.Add(delay).UTC().Format(time.RFC3339), d.ID, d.Destination, owner, d.Attempts)
	if err != nil {
		return err
	}
	count, err := updated.RowsAffected()
	if err != nil {
		return err
	}
	if count > 0 && result == BackupDeliveryRateLimited {
		if err = extendNotificationDelay(ctx, tx, d.Destination, at.Add(retryAfter)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListBackupAlertDeliveries returns routed outcomes, newest event first and then
// destination ID. Unrouted events have no outcomes and are not included.
func (s *Store) ListBackupAlertDeliveries(ctx context.Context, limit int) ([]BackupAlertDelivery, error) {
	if limit < 1 || limit > 1000 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+backupAlertDeliveryCols+`
 FROM backup_alerts a JOIN backup_alert_deliveries d ON d.alert_id = a.id ORDER BY a.id DESC, d.destination LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BackupAlertDelivery{}
	for rows.Next() {
		d, err := scanBackupAlertDelivery(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func deliveryOutcome(attempts int, destination string, result BackupDeliveryResult, retryAfter time.Duration) (string, string, time.Duration, error) {
	state, detail := "sent", ""
	delay := time.Duration(attempts) * time.Minute
	switch result {
	case BackupDeliverySent, BackupDeliveryRetry, BackupDeliveryRejected, BackupDeliveryRateUnknown, BackupDeliveryAcceptanceUnknown:
		if retryAfter != 0 {
			return "", "", 0, fmt.Errorf("retry delay requires a rate-limited result")
		}
	case BackupDeliveryRateLimited:
		if retryAfter <= 0 || retryAfter > 24*time.Hour {
			return "", "", 0, fmt.Errorf("rate-limit delay must be positive and at most 24 hours")
		}
		delay = max(delay, retryAfter)
	default:
		return "", "", 0, fmt.Errorf("invalid backup delivery result")
	}
	if result != BackupDeliverySent {
		state, detail = "pending", "Notification delivery failed; check the configured destination."
		if destination == BackupAlertWebhookDestination {
			detail = "Webhook delivery failed; check the configured endpoint."
		}
		if attempts >= BackupAlertMaxAttempts {
			state = "failed"
		}
		switch result {
		case BackupDeliveryRejected:
			state, detail = "failed", "Notification rejected; check destination configuration and access."
		case BackupDeliveryRateUnknown:
			state, detail = "failed", "Notification rate limited without a usable delay; automatic retries stopped."
		case BackupDeliveryRateLimited:
			detail = "Notification rate limited."
		case BackupDeliveryAcceptanceUnknown:
			detail = "Email acceptance is unknown; another attempt may duplicate the message."
		}
	}
	return state, detail, delay, nil
}

func extendNotificationDelay(ctx context.Context, tx *sql.Tx, destination string, notBefore time.Time) error {
	if notBefore.Nanosecond() != 0 {
		notBefore = notBefore.Truncate(time.Second).Add(time.Second)
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO backup_alert_destination_delays(destination,not_before) VALUES(?,?) ON CONFLICT(destination) DO UPDATE SET not_before=MAX(not_before,excluded.not_before)`, destination, notBefore.UTC().Format(time.RFC3339))
	return err
}
