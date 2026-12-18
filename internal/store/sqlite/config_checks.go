package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Increment when the complete configuration rule set or report semantics change.
const ConfigCheckRulesVersion = 4

type ConfigCheck struct {
	DeviceID, RunID, Revision    int64
	RulesVersion                 int
	CheckedAt, ValidUntil        time.Time
	Complete                     bool
	High, Warnings, Acknowledged int
	Report                       []byte
}

type ConfigCheckRow struct {
	DeviceID                     int64
	Name, Address, State         string
	CheckedAt                    time.Time
	High, Warnings, Acknowledged int
}

func (s *Store) ConfigCheckRevision(ctx context.Context, id int64) (int64, error) {
	var revision int64
	err := s.db.QueryRowContext(ctx, `SELECT config_check_revision FROM devices WHERE id=?`, id).Scan(&revision)
	return revision, err
}

// Publish only if the evaluated inputs still exist and no later evaluation won.
func (s *Store) SaveConfigCheck(ctx context.Context, c ConfigCheck) error {
	if len(c.Report) > 4<<20 || c.CheckedAt.IsZero() || c.ValidUntil.IsZero() {
		return errors.New("invalid configuration assessment")
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO config_checks
	(device_id,run_id,input_revision,rules_version,checked_at,valid_until,complete,high,warnings,acknowledged,report)
	SELECT id,?,?,?,?,?,?,?,?,?,? FROM devices WHERE id=? AND config_check_revision=?
	ON CONFLICT(device_id) DO UPDATE SET run_id=excluded.run_id,input_revision=excluded.input_revision,rules_version=excluded.rules_version,
	checked_at=excluded.checked_at,valid_until=excluded.valid_until,complete=excluded.complete,high=excluded.high,
	warnings=excluded.warnings,acknowledged=excluded.acknowledged,report=excluded.report
	WHERE excluded.checked_at>=config_checks.checked_at`, c.RunID, c.Revision, c.RulesVersion, c.CheckedAt.UTC().Format("2006-01-02T15:04:05.000000000Z"), c.ValidUntil.UTC().Format(time.RFC3339Nano), c.Complete, c.High, c.Warnings, c.Acknowledged, c.Report, c.DeviceID, c.Revision)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n == 0 {
		return errors.New("configuration assessment inputs changed; run the check again")
	}
	return err
}

func (s *Store) ConfigCheck(ctx context.Context, id int64) (*ConfigCheck, error) {
	c := ConfigCheck{DeviceID: id}
	var checked, until string
	err := s.db.QueryRowContext(ctx, `SELECT run_id,input_revision,rules_version,checked_at,valid_until,complete,high,warnings,acknowledged,report FROM config_checks WHERE device_id=?`, id).Scan(&c.RunID, &c.Revision, &c.RulesVersion, &checked, &until, &c.Complete, &c.High, &c.Warnings, &c.Acknowledged, &c.Report)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	c.CheckedAt, err = time.Parse(time.RFC3339Nano, checked)
	if err != nil {
		return nil, err
	}
	c.ValidUntil, err = time.Parse(time.RFC3339Nano, until)
	return &c, err
}

// Classification is shared by totals and paged results. Missing or stale evidence
// is never clean, even when its last stored severity counts were zero.
const configCheckBrowse = `WITH classified AS (SELECT d.id,d.name,d.address,
 COALESCE(c.checked_at,'') checked_at,COALESCE(c.high,0) high,COALESCE(c.warnings,0) warnings,COALESCE(c.acknowledged,0) acknowledged,
 CASE WHEN c.device_id IS NULL OR c.input_revision<>d.config_check_revision OR c.rules_version<>?
 OR EXISTS (SELECT 1 FROM config_check_attempts a WHERE a.device_id=d.id AND rtrim(a.attempted_at,'Z')>=rtrim(c.checked_at,'Z'))
 OR c.complete=0 OR julianday(c.valid_until)<=julianday(?) OR julianday(c.checked_at)>julianday(?) THEN 'unavailable'
 WHEN c.high>0 THEN 'high' WHEN c.warnings>0 THEN 'warnings' ELSE 'clean' END state
 FROM devices d LEFT JOIN config_checks c ON c.device_id=d.id) `

func (s *Store) ConfigCheckCounts(ctx context.Context, at time.Time) (map[string]int, error) {
	rows, err := s.db.QueryContext(ctx, configCheckBrowse+`SELECT state,count(*) FROM classified GROUP BY state`, ConfigCheckRulesVersion, at.UTC().Format(time.RFC3339Nano), at.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{"high": 0, "warnings": 0, "clean": 0, "unavailable": 0, "all": 0, "attention": 0}
	for rows.Next() {
		var state string
		var n int
		if err := rows.Scan(&state, &n); err != nil {
			return nil, err
		}
		out[state] = n
		out["all"] += n
	}
	out["attention"] = out["high"] + out["warnings"]
	return out, rows.Err()
}

func (s *Store) ConfigChecksPage(ctx context.Context, filter, q string, at time.Time, limit, offset int) ([]ConfigCheckRow, int, error) {
	where := map[string]string{"all": "1=1", "attention": "state IN ('high','warnings')", "high": "state='high'", "warnings": "state='warnings'", "clean": "state='clean'", "unavailable": "state='unavailable'"}[filter]
	if where == "" || limit < 1 || limit > 100 || offset < 0 || len(q) > 128 {
		return nil, 0, errors.New("invalid config checks filter")
	}
	where += ` AND (instr(lower(name),lower(?))>0 OR instr(lower(address),lower(?))>0)`
	args := []any{ConfigCheckRulesVersion, at.UTC().Format(time.RFC3339Nano), at.UTC().Format(time.RFC3339Nano), q, q}
	return pageList(ctx, s, configCheckBrowse+`SELECT count(*) FROM classified WHERE `+where, configCheckBrowse+`SELECT id,name,address,state,checked_at,high,warnings,acknowledged FROM classified WHERE `+where+` ORDER BY name,id LIMIT ? OFFSET ?`, func(row interface{ Scan(...any) error }) (ConfigCheckRow, error) {
		var v ConfigCheckRow
		var checked string
		err := row.Scan(&v.DeviceID, &v.Name, &v.Address, &v.State, &checked, &v.High, &v.Warnings, &v.Acknowledged)
		if err == nil && checked != "" {
			v.CheckedAt, err = time.Parse(time.RFC3339Nano, checked)
		}
		return v, err
	}, limit, offset, args...)
}
