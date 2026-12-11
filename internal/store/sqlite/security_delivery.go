package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// SecurityDeliveryEvidence reads the last successfully delivered finding set.
func (s *Store) SecurityDeliveryEvidence(ctx context.Context, device int64, destination string) (fingerprint, evidence string, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT delivered_fingerprint,delivered_evidence FROM security_deliveries WHERE device_id=? AND destination=?`, device, destination).Scan(&fingerprint, &evidence)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return
}

// ClaimSecurityDelivery compares the caller's baseline before leasing a change.
// Failed deliveries leave that baseline intact for bounded job retries.
func (s *Store) ClaimSecurityDelivery(ctx context.Context, device int64, destination, fingerprint, evidence, previous, token string, at time.Time) (bool, error) {
	if device <= 0 || destination == "" || len(destination) > 256 || len(fingerprint) > 64 || len(evidence) > 1<<20 || token == "" {
		return false, errors.New("invalid security delivery")
	}
	stamp := at.UTC().Format("2006-01-02T15:04:05.000000000Z")
	until := at.Add(2 * time.Minute).UTC().Format("2006-01-02T15:04:05.000000000Z")
	// A clean initial check is silent. An existing nonempty delivered fingerprint
	// can transition to empty once the caller has verified complete evidence.
	res, err := s.db.ExecContext(ctx, `INSERT INTO security_deliveries(device_id,destination,pending_fingerprint,pending_evidence,lease_token,lease_until)
SELECT ?,?,?,?,?,? WHERE ?<>'' OR EXISTS(SELECT 1 FROM security_deliveries WHERE device_id=? AND destination=?)
ON CONFLICT(device_id,destination) DO UPDATE SET pending_fingerprint=excluded.pending_fingerprint,pending_evidence=excluded.pending_evidence,lease_token=excluded.lease_token,lease_until=excluded.lease_until
WHERE security_deliveries.lease_until<? AND security_deliveries.delivered_fingerprint<>excluded.pending_fingerprint AND security_deliveries.delivered_fingerprint=?`, device, destination, fingerprint, evidence, token, until, fingerprint, device, destination, stamp, previous)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (s *Store) FinishSecurityDelivery(ctx context.Context, device int64, destination, token string, delivered bool) error {
	res, err := s.db.ExecContext(ctx, `UPDATE security_deliveries SET delivered_fingerprint=CASE WHEN ? THEN pending_fingerprint ELSE delivered_fingerprint END,delivered_evidence=CASE WHEN ? THEN pending_evidence ELSE delivered_evidence END,lease_token='',lease_until='' WHERE device_id=? AND destination=? AND lease_token=?`, delivered, delivered, device, destination, token)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return errors.New("security delivery lease replaced")
	}
	return nil
}
