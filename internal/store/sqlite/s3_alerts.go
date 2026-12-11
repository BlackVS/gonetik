package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/BlackVS/gonetik/internal/storageformat"
)

// S3Alert contains only fixed classifications and stable IDs, never endpoint or credential text.
type S3Alert struct {
	ID, DestinationID          int64
	Recipient, Category, State string
	At                         time.Time
	DeliveryState, Detail      string
	Attempts                   int
}

func (s *Store) SetS3Alerts(ctx context.Context, id, revision, generation int64, enabled bool, actor string, at time.Time) error {
	if actor == "" || at.IsZero() {
		return errors.New("invalid alert change")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	r, err := tx.ExecContext(ctx, `UPDATE s3_monitoring SET alerts=?,generation=generation+1,next_at=?,lease_token='',lease_until=0 WHERE destination_id=? AND generation=? AND (enabled=1 OR ?=0) AND EXISTS(SELECT 1 FROM s3_destinations WHERE id=? AND revision=?)`, enabled, at.Unix(), id, generation, enabled, id, revision)
	if err != nil {
		return err
	}
	n, err := r.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrS3DestinationConflict
	}
	if err = resetS3Incidents(ctx, tx, id); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO audit_log(at,actor,action,detail,mutating) VALUES(?,?,'s3_alerts.changed',?,1)`, now(), actor, fmt.Sprintf("destination=%d enabled=%t", id, enabled)); err != nil {
		return err
	}
	return tx.Commit()
}

func (a S3Alert) Channel() string {
	if strings.HasPrefix(a.Recipient, "telegram:") {
		return "Telegram"
	}
	return "Email"
}

func resetS3Incidents(ctx context.Context, tx *sql.Tx, id int64) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM s3_incidents WHERE destination_id=?`, id); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE s3_alerts SET delivery_state='cancelled',lease_owner='',lease_until=0,detail='Destination settings or monitoring activation changed.' WHERE destination_id=? AND delivery_state IN ('pending','sending')`, id)
	return err
}

// recordS3Incidents runs in the same transaction as the revision-fenced observation.
// Each recipient has its own baseline; a newly configured recipient never receives
// a recovery for an incident it was not assigned.
func recordS3Incidents(ctx context.Context, tx *sql.Tx, c S3MonitorClaim, r storageformat.Inspection, recipients []string, notificationRevision int64, at time.Time) error {
	var enabled bool
	var generation int64
	if err := tx.QueryRowContext(ctx, `SELECT alerts,generation FROM s3_monitoring WHERE destination_id=?`, c.ID).Scan(&enabled, &generation); err != nil {
		return err
	}
	if !enabled || len(recipients) == 0 {
		return nil
	}
	var current int64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE((SELECT revision FROM notification_settings WHERE id=1),0)`).Scan(&current); err != nil {
		return err
	}
	if current != notificationRevision {
		return nil
	}
	states := map[string]string{"access": "failed"}
	if r.Complete {
		states["access"] = "ok"
		if r.Capacity == "ok" || r.Capacity == "warning" || r.Capacity == "alert" {
			states["capacity"] = r.Capacity
		}
	}
	// Retain the last verified certificate even if its scan failed later.
	verifiedNow := r.CertificateExpiresAt != nil
	if !verifiedNow {
		var expiry int64
		if err := tx.QueryRowContext(ctx, `SELECT certificate_expires FROM s3_monitoring WHERE destination_id=?`, c.ID).Scan(&expiry); err != nil {
			return err
		}
		if expiry != 0 {
			at := time.Unix(expiry, 0).UTC()
			r.CertificateExpiresAt = &at
		}
	}
	if r.CertificateExpiresAt != nil {
		state := "ok"
		switch {
		case !r.CertificateExpiresAt.After(at):
			state = "expired"
		case !r.CertificateExpiresAt.After(at.Add(7 * 24 * time.Hour)):
			state = "urgent"
		case !r.CertificateExpiresAt.After(at.Add(30 * 24 * time.Hour)):
			state = "warning"
		}
		if verifiedNow || state != "ok" {
			states["certificate"] = state
		}
	}
	for _, recipient := range recipients {
		for _, category := range []string{"access", "certificate", "capacity"} {
			state, observed := states[category]
			if !observed {
				continue
			}
			var old string
			err := tx.QueryRowContext(ctx, `SELECT state FROM s3_incidents WHERE destination_id=? AND recipient=? AND category=?`, c.ID, recipient, category).Scan(&old)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if old == state {
				continue
			}
			if _, err = tx.ExecContext(ctx, `INSERT INTO s3_incidents(destination_id,recipient,category,state) VALUES(?,?,?,?) ON CONFLICT(destination_id,recipient,category) DO UPDATE SET state=excluded.state`, c.ID, recipient, category, state); err != nil {
				return err
			}
			if state == "ok" && (old == "" || old == "ok") {
				continue
			}
			if _, err = tx.ExecContext(ctx, `INSERT INTO s3_alerts(destination_id,revision,generation,recipient,category,state,created_at,next_at) VALUES(?,?,?,?,?,?,?,?)`, c.ID, c.Revision, generation, recipient, category, state, at.Unix(), at.Unix()); err != nil {
				return err
			}
		}
	}
	return nil
}

func validS3Recipients(ids []string) bool {
	if len(ids) > 2 {
		return false
	}
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] || !backupAlertDestinationPattern.MatchString(id) || (!strings.HasPrefix(id, "email:v1:") && !strings.HasPrefix(id, "telegram:v1:")) {
			return false
		}
		seen[id] = true
	}
	return true
}

const s3AlertCols = `id,destination_id,recipient,category,state,created_at,delivery_state,attempts,detail`

func scanS3Alert(row interface{ Scan(...any) error }) (a S3Alert, err error) {
	var at int64
	err = row.Scan(&a.ID, &a.DestinationID, &a.Recipient, &a.Category, &a.State, &at, &a.DeliveryState, &a.Attempts, &a.Detail)
	a.At = time.Unix(at, 0).UTC()
	return
}

func (s *Store) ClaimS3Alert(ctx context.Context, recipient, owner string, at time.Time) (S3Alert, error) {
	if !validS3Recipients([]string{recipient}) || owner == "" {
		return S3Alert{}, errors.New("invalid S3 alert claim")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return S3Alert{}, err
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `UPDATE s3_alerts SET delivery_state='failed',detail='Delivery outcome unknown after interrupted final attempt.',lease_owner='',lease_until=0 WHERE recipient=? AND delivery_state='sending' AND lease_until<=? AND attempts>=3`, recipient, at.Unix())
	if err != nil {
		return S3Alert{}, err
	}
	a, err := scanS3Alert(tx.QueryRowContext(ctx, `UPDATE s3_alerts SET delivery_state='sending',attempts=attempts+1,lease_owner=?,lease_until=? WHERE id=(
 SELECT a.id FROM s3_alerts a JOIN s3_monitoring m ON m.destination_id=a.destination_id JOIN s3_destinations d ON d.id=a.destination_id
 WHERE a.recipient=? AND a.attempts<3 AND m.enabled=1 AND m.alerts=1 AND m.generation=a.generation AND d.revision=a.revision
 AND ((a.delivery_state='pending' AND a.next_at<=?) OR (a.delivery_state='sending' AND a.lease_until<=?))
 AND NOT EXISTS(SELECT 1 FROM backup_alert_destination_delays delay WHERE delay.destination=a.recipient AND delay.not_before>?)
 AND NOT EXISTS(SELECT 1 FROM s3_alerts prior WHERE prior.destination_id=a.destination_id AND prior.recipient=a.recipient AND prior.category=a.category AND prior.id<a.id AND prior.delivery_state IN ('pending','sending'))
 ORDER BY a.id LIMIT 1) RETURNING `+s3AlertCols, owner, at.Add(time.Minute).Unix(), recipient, at.Unix(), at.Unix(), at.UTC().Format(time.RFC3339)))
	if errors.Is(err, sql.ErrNoRows) {
		if e := tx.Commit(); e != nil {
			return a, e
		}
		return a, err
	}
	if err != nil {
		return a, err
	}
	return a, tx.Commit()
}

func (s *Store) CompleteS3Alert(ctx context.Context, a S3Alert, owner string, result BackupDeliveryResult, retryAfter time.Duration, at time.Time) error {
	state, detail, delay, err := deliveryOutcome(a.Attempts, a.Recipient, result, retryAfter)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	r, err := tx.ExecContext(ctx, `UPDATE s3_alerts SET delivery_state=?,detail=?,next_at=?,lease_owner='',lease_until=0 WHERE id=? AND recipient=? AND delivery_state='sending' AND lease_owner=? AND attempts=?`, state, detail, at.Add(delay).Unix(), a.ID, a.Recipient, owner, a.Attempts)
	if err != nil {
		return err
	}
	n, err := r.RowsAffected()
	if err != nil {
		return err
	}
	if n > 0 && result == BackupDeliveryRateLimited {
		if err = extendNotificationDelay(ctx, tx, a.Recipient, at.Add(retryAfter)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) S3AlertHistory(ctx context.Context, id int64) ([]S3Alert, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+s3AlertCols+` FROM s3_alerts WHERE destination_id=? ORDER BY id DESC LIMIT 20`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []S3Alert{}
	for rows.Next() {
		a, err := scanS3Alert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
