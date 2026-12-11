package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"strings"
)

var ErrNotificationConflict = errors.New("notification settings changed; reload before saving")

func (s *Store) NotificationSettings(ctx context.Context) (revision int64, sealed []byte, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT revision,sealed FROM notification_settings WHERE id=1`).Scan(&revision, &sealed)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return
}

func (s *Store) SaveNotificationSettings(ctx context.Context, revision int64, sealed []byte, actor string) error {
	if revision < 0 || revision == math.MaxInt64 || len(sealed) == 0 || strings.TrimSpace(actor) == "" {
		return fmt.Errorf("invalid notification settings")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `UPDATE notification_settings SET revision=revision WHERE id=1`); err != nil {
		return err
	}
	var current int64
	err = tx.QueryRowContext(ctx, `SELECT revision FROM notification_settings WHERE id=1`).Scan(&current)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if current != revision {
		return ErrNotificationConflict
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO notification_settings(id,revision,sealed) VALUES(1,?,?) ON CONFLICT(id) DO UPDATE SET revision=excluded.revision,sealed=excluded.sealed`, revision+1, sealed); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO audit_log(at,actor,action,detail,mutating) VALUES(?,?,'notifications.saved',?,1)`, now(), actor, fmt.Sprintf("revision=%d", revision+1)); err != nil {
		return err
	}
	return tx.Commit()
}

// ResealNotificationSettings is used by offline, resumable master-key rotation.
func (s *Store) ResealNotificationSettings(ctx context.Context, previous, sealed []byte) error {
	result, err := s.db.ExecContext(ctx, `UPDATE notification_settings SET sealed=? WHERE id=1 AND sealed=?`, sealed, previous)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n != 1 {
		return ErrNotificationConflict
	}
	return err
}
