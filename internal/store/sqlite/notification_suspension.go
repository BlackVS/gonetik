package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

type NotificationChannelState struct {
	Channel   string
	Suspended bool
}

func (s *Store) NotificationChannelStates(ctx context.Context) ([]NotificationChannelState, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT channel,suspended FROM notification_channel_state ORDER BY channel`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NotificationChannelState
	for rows.Next() {
		var state NotificationChannelState
		if err := rows.Scan(&state.Channel, &state.Suspended); err != nil {
			return nil, err
		}
		out = append(out, state)
	}
	return out, rows.Err()
}

// SetNotificationChannelSuspended is a conversion/resume primitive, not an
// edition converter. The caller must have stopped old senders before suspension.
// Resume applies to future events only; old pending deliveries remain suspended.
func (s *Store) SetNotificationChannelSuspended(ctx context.Context, channel string, suspended bool, actor string) error {
	if (channel != "email" && channel != "telegram" && channel != "webhook") || actor == "" {
		return errors.New("invalid notification suspension")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := setNotificationChannelSuspended(ctx, tx, channel, suspended, actor); err != nil {
		return err
	}
	return tx.Commit()
}

func setNotificationChannelSuspended(ctx context.Context, tx *sql.Tx, channel string, suspended bool, actor string) error {
	var err error
	if _, err = tx.ExecContext(ctx, `UPDATE notification_channel_state SET changed_at=changed_at WHERE channel=?`, channel); err != nil {
		return err
	}
	var current bool
	err = tx.QueryRowContext(ctx, `SELECT suspended FROM notification_channel_state WHERE channel=?`, channel).Scan(&current)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if (err == nil && current == suspended) || (errors.Is(err, sql.ErrNoRows) && !suspended) {
		return nil
	}

	if _, err = tx.ExecContext(ctx, `INSERT INTO notification_channel_state(channel,suspended,cutoff_alert_id,changed_at)
 VALUES(?,?,(SELECT COALESCE(MAX(id),0) FROM backup_alerts),?)
 ON CONFLICT(channel) DO UPDATE SET suspended=excluded.suspended,cutoff_alert_id=excluded.cutoff_alert_id,changed_at=excluded.changed_at`, channel, suspended, now()); err != nil {
		return err
	}
	pattern := channel + ":%"
	var active int
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM backup_alert_deliveries WHERE (destination=? OR destination LIKE ?) AND delivery_state='sending' AND lease_until>?`, channel, pattern, time.Now().UTC().Format(time.RFC3339)).Scan(&active); err != nil {
		return err
	}
	if active != 0 {
		return errors.New("notification delivery is still active; wait before changing suspension")
	}
	if _, err = tx.ExecContext(ctx, `UPDATE backup_alert_deliveries SET delivery_state='suspended',delivery_error='Delivery suspended; retained for history.',lease_owner='',lease_until='' WHERE (destination=? OR destination LIKE ?) AND delivery_state IN ('pending','sending')`, channel, pattern); err != nil {
		return err
	}
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM s3_alerts WHERE recipient LIKE ? AND delivery_state='sending' AND lease_until>?`, pattern, time.Now().Unix()).Scan(&active); err != nil {
		return err
	}
	if active != 0 {
		return errors.New("storage notification delivery is still active; wait before changing suspension")
	}
	if _, err = tx.ExecContext(ctx, `UPDATE s3_alerts SET delivery_state='suspended',detail='Delivery suspended; retained for history.',lease_owner='',lease_until=0 WHERE recipient LIKE ? AND delivery_state IN ('pending','sending')`, pattern); err != nil {
		return err
	}
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM security_deliveries WHERE (destination=? OR destination LIKE ?) AND lease_until>?`, channel, pattern, time.Now().UTC().Format("2006-01-02T15:04:05.000000000Z")).Scan(&active); err != nil {
		return err
	}
	if active != 0 {
		return errors.New("security notification delivery is still active; wait before changing suspension")
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO audit_log(at,actor,action,detail,mutating) VALUES(?,?,'notifications.suspension',?,1)`, now(), actor, fmt.Sprintf("channel=%s suspended=%t; only future events may resume", channel, suspended)); err != nil {
		return err
	}
	return nil
}
