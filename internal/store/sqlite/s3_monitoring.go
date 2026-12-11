package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/BlackVS/gonetik/internal/storageformat"
)

// S3Monitor contains observations only, never endpoint names or credentials.
type S3Monitor struct {
	CertificateExpiresAt *time.Time
	Alerts               bool
	Enabled              bool
	Generation           int64
	NextAt               time.Time
	LeaseUntil           time.Time
	Latest               *storageformat.Inspection
	LastSuccess          *storageformat.Inspection
	Attempts             int
}
type S3MonitorClaim struct {
	ID, Revision int64
	Token        string
}

func (s *Store) S3Monitoring(ctx context.Context, id int64) (m S3Monitor, err error) {
	var next, lease, certificate int64
	var latest, success []byte
	err = s.db.QueryRowContext(ctx, `SELECT m.certificate_expires,m.alerts,m.enabled,m.generation,m.next_at,m.lease_until,m.latest,m.last_success,m.attempts FROM s3_monitoring m JOIN s3_destinations d ON d.id=m.destination_id WHERE d.id=?`, id).Scan(&certificate, &m.Alerts, &m.Enabled, &m.Generation, &next, &lease, &latest, &success, &m.Attempts)
	if errors.Is(err, sql.ErrNoRows) {
		_, err = s.S3DestinationMetadata(ctx, id)
		return m, err
	}
	if err != nil {
		return m, err
	}
	if certificate != 0 {
		at := time.Unix(certificate, 0).UTC()
		m.CertificateExpiresAt = &at
	}
	if next != 0 {
		m.NextAt = time.Unix(next, 0).UTC()
	}
	if lease != 0 {
		m.LeaseUntil = time.Unix(lease, 0).UTC()
	}
	if len(latest) > 0 {
		if err = json.Unmarshal(latest, &m.Latest); err != nil {
			return m, err
		}
	}
	if len(success) > 0 {
		err = json.Unmarshal(success, &m.LastSuccess)
	}
	return m, err
}

// SetS3Monitoring fences outstanding checks and stale confirmation dialogs.
func (s *Store) SetS3Monitoring(ctx context.Context, id, revision, generation int64, enabled bool, actor string, at time.Time) error {
	if actor == "" || at.IsZero() {
		return errors.New("invalid monitoring change")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var rev int64
	if err = tx.QueryRowContext(ctx, `SELECT revision FROM s3_destinations WHERE id=?`, id).Scan(&rev); err != nil {
		return err
	}
	if rev != revision {
		return ErrS3DestinationConflict
	}
	var current int64
	err = tx.QueryRowContext(ctx, `SELECT generation FROM s3_monitoring WHERE destination_id=?`, id).Scan(&current)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if current != generation {
		return ErrS3DestinationConflict
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO s3_monitoring(destination_id,enabled,generation,next_at) VALUES(?,?,1,?) ON CONFLICT(destination_id) DO UPDATE SET enabled=excluded.enabled,generation=generation+1,next_at=excluded.next_at,lease_token='',lease_until=0`, id, enabled, at.Unix())
	if err != nil {
		return err
	}
	if err = resetS3Incidents(ctx, tx, id); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO audit_log(at,actor,action,detail,mutating) VALUES(?,?,'s3_monitoring.changed',?,1)`, now(), actor, fmt.Sprintf("destination=%d enabled=%t", id, enabled)); err != nil {
		return err
	}
	return tx.Commit()
}

// ClaimS3Monitor selects one due destination atomically, including abandoned leases.
func (s *Store) ClaimS3Monitor(ctx context.Context, token string, at time.Time) (c S3MonitorClaim, err error) {
	if token == "" || at.IsZero() {
		return c, errors.New("invalid monitoring claim")
	}
	c.Token = token
	err = s.db.QueryRowContext(ctx, `UPDATE s3_monitoring SET lease_token=?,lease_until=? WHERE destination_id=(SELECT destination_id FROM s3_monitoring WHERE enabled=1 AND next_at<=? AND lease_until<=? ORDER BY next_at,destination_id LIMIT 1) RETURNING destination_id,(SELECT revision FROM s3_destinations WHERE id=destination_id)`, token, at.Add(2*time.Minute).Unix(), at.Unix(), at.Unix()).Scan(&c.ID, &c.Revision)
	return c, err
}

func (s *Store) S3MonitorClaimCurrent(ctx context.Context, c S3MonitorClaim, at time.Time) (bool, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM s3_monitoring m JOIN s3_destinations d ON d.id=m.destination_id WHERE d.id=? AND d.revision=? AND m.enabled=1 AND m.lease_token=? AND m.lease_until>?`, c.ID, c.Revision, c.Token, at.Unix()).Scan(&count)
	return count == 1, err
}

// CompleteS3Monitor never lets an old worker overwrite a newer configuration or lease.
func (s *Store) CompleteS3Monitor(ctx context.Context, c S3MonitorClaim, result storageformat.Inspection, attempts int, at time.Time) (bool, error) {
	return s.CompleteS3MonitorWithAlerts(ctx, c, result, attempts, at, nil, 0)
}

func (s *Store) CompleteS3MonitorWithAlerts(ctx context.Context, c S3MonitorClaim, result storageformat.Inspection, attempts int, at time.Time, recipients []string, notificationRevision int64) (bool, error) {
	if !validS3Recipients(recipients) {
		return false, errors.New("invalid S3 recipients")
	}
	if attempts < 1 || attempts > 3 || result.StartedAt.IsZero() || result.FinishedAt.IsZero() {
		return false, errors.New("invalid monitoring result")
	}
	// Only fixed inspector classifications may reach persistent state or HTML.
	switch result.Failure {
	case "", "configuration", "tls", "authorization", "timeout", "connection", "service", "response", "limit", "cancelled":
	default:
		return false, errors.New("invalid monitoring failure classification")
	}
	body, err := json.Marshal(result)
	if err != nil {
		return false, err
	}
	var certificate any
	if result.CertificateExpiresAt != nil {
		certificate = result.CertificateExpiresAt.Unix()
	}
	var success any
	if result.Complete {
		success = body
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	r, err := tx.ExecContext(ctx, `UPDATE s3_monitoring SET certificate_expires=COALESCE(?,certificate_expires),latest=?,last_success=COALESCE(?,last_success),attempts=?,next_at=?,lease_token='',lease_until=0 WHERE destination_id=? AND enabled=1 AND lease_token=? AND lease_until>? AND EXISTS(SELECT 1 FROM s3_destinations WHERE id=? AND revision=?)`, certificate, body, success, attempts, at.Add(time.Hour).Unix(), c.ID, c.Token, at.Unix(), c.ID, c.Revision)
	if err != nil {
		return false, err
	}
	n, err := r.RowsAffected()
	if err != nil {
		return false, err
	}
	if n == 1 {
		if err = recordS3Incidents(ctx, tx, c, result, recipients, notificationRevision, at); err != nil {
			return false, err
		}
	}
	return n == 1, tx.Commit()
}

func (s *Store) ReleaseS3Monitor(ctx context.Context, c S3MonitorClaim) error {
	_, err := s.db.ExecContext(ctx, `UPDATE s3_monitoring SET lease_token='',lease_until=0 WHERE destination_id=? AND lease_token=?`, c.ID, c.Token)
	return err
}
