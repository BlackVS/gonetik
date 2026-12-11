package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// SecurityTriageVersion invalidates saved assessments when matching policy changes.
const SecurityTriageVersion = 3

// SecurityFeedState keeps last-known-good public data separate from the most
// recent attempt. Failed retrieval never replaces a usable snapshot.
type SecurityFeedState struct {
	AttemptedParser int
	ParsedParser    int
	Source          string
	AttemptedAt     string
	FetchedAt       string
	LastError       string
	Snapshot        []byte
}

func (s *Store) SecurityFeeds(ctx context.Context) ([]SecurityFeedState, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT source,attempted_at,fetched_at,last_error,snapshot,attempted_parser,parsed_parser FROM security_feed_state ORDER BY source`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SecurityFeedState
	for rows.Next() {
		var v SecurityFeedState
		if err = rows.Scan(&v.Source, &v.AttemptedAt, &v.FetchedAt, &v.LastError, &v.Snapshot, &v.AttemptedParser, &v.ParsedParser); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func validSecuritySource(source string) bool {
	switch source {
	case "mikrotik-security", "mikrotik-changelog", "nvd", "cisa-kev", "cve-program":
		return true
	}
	return false
}

func (s *Store) ClaimSecurityRefresh(ctx context.Context, token string, at time.Time) (bool, error) {
	if token == "" {
		return false, errors.New("missing refresh token")
	}
	stamp := at.UTC().Format("2006-01-02T15:04:05.000000000Z")
	until := at.Add(10 * time.Minute).UTC().Format("2006-01-02T15:04:05.000000000Z")
	res, err := s.db.ExecContext(ctx, `INSERT INTO security_refresh_lock(id,lease_token,lease_until) VALUES(1,?,?) ON CONFLICT(id) DO UPDATE SET lease_token=excluded.lease_token,lease_until=excluded.lease_until WHERE security_refresh_lock.lease_until<?`, token, until, stamp)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (s *Store) ReleaseSecurityRefresh(ctx context.Context, token string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM security_refresh_lock WHERE id=1 AND lease_token=?`, token)
	return err
}

func (s *Store) SaveSecurityCheck(ctx context.Context, id int64, version string, at time.Time, affected, unassessed, conflicts, declined, unavailable int, healthy bool, report []byte) error {
	if id <= 0 || at.IsZero() || affected < 0 || unassessed < 0 || conflicts < 0 || declined < 0 || unavailable < 0 || len(report) == 0 || len(report) > 24<<20 {
		return errors.New("invalid security check")
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO security_device_checks(device_id,version,checked_at,affected,unassessed,conflicts,declined,unavailable,triage_version,sources_healthy,report) VALUES(?,?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(device_id) DO UPDATE SET version=excluded.version,checked_at=excluded.checked_at,affected=excluded.affected,unassessed=excluded.unassessed,conflicts=excluded.conflicts,declined=excluded.declined,unavailable=excluded.unavailable,triage_version=excluded.triage_version,sources_healthy=excluded.sources_healthy,report=excluded.report`, id, version, at.UTC().Format(time.RFC3339Nano), affected, unassessed, conflicts, declined, unavailable, SecurityTriageVersion, healthy, report)
	return err
}

func (s *Store) SecurityCheck(ctx context.Context, id int64) ([]byte, error) {
	var body []byte
	err := s.db.QueryRowContext(ctx, `SELECT report FROM security_device_checks WHERE device_id=?`, id).Scan(&body)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return body, err
}

// ClaimSecurityFeed serializes public retrieval across worker processes. A
// stale worker's completion is refused using its token after lease replacement.
func (s *Store) ClaimSecurityFeed(ctx context.Context, source, token string, at time.Time, force bool) (bool, error) {
	if !validSecuritySource(source) || token == "" || len(token) > 128 {
		return false, errors.New("invalid security feed claim")
	}
	stamp := at.UTC().Format("2006-01-02T15:04:05.000000000Z")
	cutoff := at.Add(-6 * time.Hour).UTC().Format("2006-01-02T15:04:05.000000000Z")
	if force {
		cutoff = stamp
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO security_feed_state(source,attempted_at,lease_token,lease_until) VALUES(?,?,?,?)
ON CONFLICT(source) DO UPDATE SET attempted_at=excluded.attempted_at,lease_token=excluded.lease_token,lease_until=excluded.lease_until
WHERE security_feed_state.lease_until < ? AND security_feed_state.attempted_at < ?`, source, stamp, token, at.Add(4*time.Minute).UTC().Format("2006-01-02T15:04:05.000000000Z"), stamp, cutoff)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (s *Store) FinishSecurityFeed(ctx context.Context, source, token string, at time.Time, body []byte, failure string) error {
	if !validSecuritySource(source) || token == "" || len(body) > 24<<20 || len(failure) > 256 || (failure == "" && len(body) == 0) || (failure != "" && len(body) != 0) {
		return errors.New("invalid security feed completion")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var res sql.Result
	if failure != "" {
		res, err = tx.ExecContext(ctx, `UPDATE security_feed_state SET last_error=?,lease_token='',lease_until='' WHERE source=? AND lease_token=?`, failure, source, token)
	} else {
		res, err = tx.ExecContext(ctx, `UPDATE security_feed_state SET snapshot=?,fetched_at=?,parsed_parser=attempted_parser,last_error='',lease_token='',lease_until='' WHERE source=? AND lease_token=?`, body, at.UTC().Format("2006-01-02T15:04:05.000000000Z"), source, token)
	}
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("security feed lease was replaced")
	}
	if failure == "" && (source == "nvd" || source == "cve-program") {
		if err = expireSecurityDecisions(ctx, tx); err != nil {
			return err
		}
	}
	return tx.Commit()
}
