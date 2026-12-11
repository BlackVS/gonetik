package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"github.com/BlackVS/gonetik/internal/domain"
	"time"
)

// ClaimSecurityFeedParser permits one early attempt per parser generation.
// Failed attempts keep that generation and obey the normal retry interval.
// Explicit operator retries have a one-minute floor, shared across workers.
func (s *Store) ClaimSecurityFeedParser(ctx context.Context, source, token string, at time.Time, parser int, manual bool) (bool, error) {
	if !validSecuritySource(source) || token == "" || parser < 1 {
		return false, ErrInvalidSecurityRefresh
	}
	interval := 6 * time.Hour
	if manual {
		interval = time.Minute
	}
	stamp := at.UTC().Format("2006-01-02T15:04:05.000000000Z")
	cutoff := at.Add(-interval).UTC().Format("2006-01-02T15:04:05.000000000Z")
	res, err := s.db.ExecContext(ctx, `INSERT INTO security_feed_state(source,attempted_at,lease_token,lease_until,attempted_parser) VALUES(?,?,?,?,?)
 ON CONFLICT(source) DO UPDATE SET attempted_at=excluded.attempted_at,lease_token=excluded.lease_token,lease_until=excluded.lease_until,attempted_parser=excluded.attempted_parser
 WHERE security_feed_state.lease_until < ? AND ((? AND security_feed_state.attempted_parser < ?) OR security_feed_state.attempted_at < ?)`, source, stamp, token, at.Add(4*time.Minute).UTC().Format("2006-01-02T15:04:05.000000000Z"), parser, stamp, !manual, parser, cutoff)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

var ErrInvalidSecurityRefresh = fmt.Errorf("invalid security refresh")

func (s *Store) LatestSecurityRefresh(ctx context.Context) (*domain.JobRun, error) {
	run, err := scanRun(s.db.QueryRowContext(ctx, `SELECT `+runCols+` FROM job_runs WHERE kind='security_refresh' ORDER BY id DESC LIMIT 1`))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &run, nil
}

// EnqueueSecurityRefresh coalesces active manual refreshes and double clicks.
func (s *Store) EnqueueSecurityRefresh(ctx context.Context) (int64, bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, false, err
	}
	defer tx.Rollback()
	cutoff := time.Now().Add(-time.Minute).UTC().Format(time.RFC3339Nano)
	where := `kind='security_refresh' AND (state IN ('queued','running') OR queued_at>=?)`
	res, err := tx.ExecContext(ctx, `INSERT INTO job_runs(kind,device_id,state,queued_at) SELECT 'security_refresh',NULL,'queued',? WHERE NOT EXISTS(SELECT 1 FROM job_runs WHERE `+where+`)`, now(), cutoff)
	if err != nil {
		return 0, false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, false, err
	}
	if n > 0 {
		id, err := res.LastInsertId()
		if err != nil {
			return 0, false, err
		}
		return id, true, tx.Commit()
	}
	var id int64
	err = tx.QueryRowContext(ctx, `SELECT id FROM job_runs WHERE `+where+` ORDER BY id DESC LIMIT 1`, cutoff).Scan(&id)
	if err != nil {
		return 0, false, err
	}
	return id, false, tx.Commit()
}
