package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

// EnqueueRun adds one device task to the durable queue. A run of the same kind
// already queued for the same device *by the same definition* is not
// duplicated; the existing run's id is returned with enqueued=false.
//
// The definition is part of the identity, not incidental: two schedules of one
// kind on one device are a normal setup (an hourly plain backup and a nightly
// `sensitive=true` one; update checks on two channels), and their parameters
// come from the queued row's definition_id. Deduping on (kind, device) alone
// made the second schedule a silent no-op whenever the first was already
// queued — and worse, the surviving run then executed with the *other*
// definition's parameters. Manual enqueues (no definition) still collapse into
// one another, which is the behavior an operator double-pressing "Back up now"
// expects.
//
// The dedup is one statement, not a SELECT followed by an INSERT: a cron fire
// (its own goroutine) racing a REST or CLI enqueue for the same device+kind
// could both pass a separate SELECT and both insert. INSERT ... WHERE NOT
// EXISTS makes the check and the write atomic; the follow-up SELECT then
// reports whichever row won.
func (s *Store) EnqueueRun(ctx context.Context, kind domain.JobKind, deviceID, definitionID int64) (id int64, enqueued bool, err error) {
	if kind == domain.JobExternalCopy || kind == domain.JobReport || kind == domain.JobSecurityRefresh {
		return 0, false, fmt.Errorf("%s requires immutable intent admission", kind)
	}
	// The dedup predicate depends on who is asking:
	//
	//   - A SCHEDULE (definitionID > 0) collides only with itself. Two schedules
	//     of one kind on one device are a normal setup (an hourly plain backup
	//     and a nightly show-sensitive one; update checks on two channels), and
	//     a run's parameters come from its definition_id — so deduping across
	//     definitions made the second schedule a silent no-op AND ran the
	//     survivor with the wrong parameters.
	//
	//   - A MANUAL enqueue (definitionID 0 — "Back up now", the CLI, the REST
	//     API) collides with any ordinary queued run of that kind for that device,
	//     scheduled or not. The operator's intent is "make sure this happens",
	//     and a run already sitting in the queue satisfies it; queueing a second
	//     one just backs the device up twice in a row.
	// Explicit protected captures have a separate queue identity.
	where := `kind = ? AND device_id = ? AND state = 'queued' AND protect_backup=0`
	args := []any{kind, deviceID}
	if definitionID > 0 {
		where += ` AND definition_id = ?`
		args = append(args, definitionID)
	}

	res, err := s.db.ExecContext(ctx,
		`INSERT INTO job_runs (definition_id, kind, device_id, state, queued_at)
		 SELECT ?, ?, ?, 'queued', ?
		 WHERE NOT EXISTS (SELECT 1 FROM job_runs WHERE `+where+`)`,
		append([]any{nullID(definitionID), kind, deviceID, now()}, args...)...)
	if err != nil {
		return 0, false, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return 0, false, err
	} else if n > 0 {
		id, err = res.LastInsertId()
		return id, true, err
	}
	// Already queued: hand back the existing run.
	err = s.db.QueryRowContext(ctx,
		`SELECT id FROM job_runs WHERE `+where+` LIMIT 1`, args...).Scan(&id)
	if err == sql.ErrNoRows {
		// It finished between the insert attempt and this read — nothing is
		// queued now, and nothing was enqueued by us.
		return 0, false, nil
	}
	return id, false, err
}

// RequeueStale returns crashed work to the queue: any run still marked
// running (the daemon died mid-flight) becomes queued again. Call at boot,
// before workers start. Like RequeueInterrupted, it refunds the attempt
// MarkRunning counted — a run killed by a crash never had its chance, and
// charging it to the retry budget would let restarts silently exhaust it.
func (s *Store) RequeueStale(ctx context.Context) (int64, error) {
	return s.RequeueStaleExcept(ctx, nil)
}

func (s *Store) RequeueStaleExcept(ctx context.Context, excluded []domain.JobKind) (int64, error) {
	query := `UPDATE job_runs SET state = 'queued', started_at = NULL, attempt = MAX(attempt - 1, 0) WHERE state = 'running'`
	var args []any
	if len(excluded) > 0 {
		query += ` AND kind NOT IN (` + strings.TrimSuffix(strings.Repeat("?,", len(excluded)), ",") + `)`
		for _, kind := range excluded {
			args = append(args, kind)
		}
	}
	res, err := s.db.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

const runCols = `id, COALESCE(definition_id, 0), kind, COALESCE(device_id, 0), state, attempt,
	queued_at, COALESCE(started_at, ''), COALESCE(finished_at, ''), COALESCE(next_attempt_at, ''), error, output, protect_backup`

// RunByID returns one durable run, including its recorded diagnostic.
func (s *Store) RunByID(ctx context.Context, id int64) (domain.JobRun, error) {
	return scanRun(s.db.QueryRowContext(ctx, `SELECT `+runCols+` FROM job_runs WHERE id = ?`, id))
}

func scanRun(row interface{ Scan(...any) error }) (domain.JobRun, error) {
	var r domain.JobRun
	var queued, started, finished, nextAttempt string
	err := row.Scan(&r.ID, &r.DefinitionID, &r.Kind, &r.DeviceID, &r.State, &r.Attempt,
		&queued, &started, &finished, &nextAttempt, &r.Error, &r.Output, &r.ProtectBackup)
	if err != nil {
		return r, err
	}
	r.QueuedAt, _ = time.Parse(time.RFC3339, queued)
	r.StartedAt, _ = time.Parse(time.RFC3339, started)
	r.FinishedAt, _ = time.Parse(time.RFC3339, finished)
	r.NextAttempt, _ = time.Parse(time.RFC3339, nextAttempt)
	return r, nil
}

// QueuedRuns returns queued runs oldest first (the dispatcher filters out
// busy devices in memory). Runs re-queued for a retry stay invisible until
// their next_attempt_at backoff elapses.
func (s *Store) QueuedRuns(ctx context.Context, limit int) ([]domain.JobRun, error) {
	return s.QueuedRunsExcept(ctx, limit, nil)
}

// QueuedRunsExcept leaves unsupported operations and their custody untouched.
// Filtering before LIMIT prevents retained module work from starving core jobs.
func (s *Store) QueuedRunsExcept(ctx context.Context, limit int, excluded []domain.JobKind) ([]domain.JobRun, error) {
	if limit <= 0 {
		limit = 50
	}
	query := `SELECT ` + runCols + ` FROM job_runs WHERE state = 'queued'
 AND (next_attempt_at IS NULL OR next_attempt_at <= ?)`
	args := []any{now()}
	if len(excluded) > 0 {
		query += ` AND kind NOT IN (` + strings.TrimSuffix(strings.Repeat("?,", len(excluded)), ",") + `)`
		for _, kind := range excluded {
			args = append(args, kind)
		}
	}
	query += ` ORDER BY queued_at, id LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)

	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.JobRun
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// MarkRunning transitions a queued run to running; ok=false means another
// worker (or a cancel) got there first.
func (s *Store) MarkRunning(ctx context.Context, id int64) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE job_runs SET state = 'running', started_at = ?, attempt = attempt + 1
		 WHERE id = ? AND state = 'queued'`, now(), id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// FinishRun records a terminal state.
func (s *Store) FinishRun(ctx context.Context, id int64, state domain.JobState, output, errMsg string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE job_runs SET state = ?, finished_at = ?, output = ?, error = ? WHERE id = ?`,
		state, now(), output, errMsg, id)
	return err
}

// RequeueInterrupted returns a running run to the queue immediately, for a
// run cut short by daemon shutdown rather than by any fault of its own. It is
// the graceful-shutdown twin of RequeueStale (which recovers the same runs
// after a crash), so `systemctl restart` and `kill -9` leave the queue in the
// same state instead of the tidy stop being the one that loses work.
//
// The attempt MarkRunning counted is given back: the run never got its chance,
// so charging it to the transient-retry budget means a run unlucky enough to
// be interrupted by two restarts is then failed outright by its first genuine
// transient error, instead of retried.
func (s *Store) RequeueInterrupted(ctx context.Context, id int64, errMsg string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE job_runs SET state = 'queued', started_at = NULL, error = ?,
		        attempt = MAX(attempt - 1, 0)
		 WHERE id = ? AND state = 'running'`, errMsg, id)
	return err
}

// RequeueForRetry returns a running run to the queue with a deferred
// next_attempt_at; the transient error text is kept for visibility while the
// run waits.
func (s *Store) RequeueForRetry(ctx context.Context, id int64, at time.Time, errMsg string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE job_runs SET state = 'queued', started_at = NULL, next_attempt_at = ?, error = ?
		 WHERE id = ? AND state = 'running'`,
		at.UTC().Format(time.RFC3339), errMsg, id)
	return err
}

// ListRuns returns recent runs, newest first.
func (s *Store) ListRuns(ctx context.Context, limit int) ([]domain.JobRun, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+runCols+` FROM job_runs ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.JobRun
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// --- job definitions ---

type ForwardHistory struct{ Last, Success int64 }

func (s *Store) ForwardHistory(ctx context.Context) (map[int64]ForwardHistory, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT definition_id,MAX(id),COALESCE(MAX(CASE WHEN state='succeeded' THEN id END),0) FROM job_runs WHERE kind=? AND definition_id IS NOT NULL GROUP BY definition_id", domain.JobDNSForwarders)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]ForwardHistory{}
	for rows.Next() {
		var id int64
		var h ForwardHistory
		if err := rows.Scan(&id, &h.Last, &h.Success); err != nil {
			return nil, err
		}
		out[id] = h
	}
	return out, rows.Err()
}

// CreateJobDef stores a scheduled job definition.
func (s *Store) CreateJobDef(ctx context.Context, d domain.JobDefinition) (int64, error) {
	if err := validateReportDefinition(d); err != nil {
		return 0, err
	}
	sel, err := json.Marshal(d.Targets)
	if err != nil {
		return 0, err
	}
	params := d.Params
	if params == nil {
		params = map[string]string{}
	}
	pj, err := json.Marshal(params)
	if err != nil {
		return 0, err
	}
	query := `INSERT INTO job_definitions (name, kind, cron_expr, target_selector, params, enabled)
		 SELECT ?, ?, ?, ?, ?, ?`
	args := []any{d.Name, d.Kind, d.CronExpr, string(sel), string(pj), d.Enabled}
	if d.Kind == domain.JobExternalCopy {
		destination, _ := strconv.ParseInt(params["destination_id"], 10, 64)
		query += ` WHERE EXISTS(SELECT 1 FROM s3_destinations WHERE id=?)`
		args = append(args, destination)
	}
	res, err := s.db.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return 0, err
	} else if n == 0 {
		return 0, ErrS3DestinationConflict
	}
	return res.LastInsertId()
}

// JobDefByName resolves a definition id by unique name.
func (s *Store) JobDefByName(ctx context.Context, name string) (int64, error) {
	var id int64
	err := s.db.QueryRowContext(ctx, `SELECT id FROM job_definitions WHERE name = ?`, name).Scan(&id)
	if err == sql.ErrNoRows {
		return 0, fmt.Errorf("no job named %q", name)
	}
	return id, err
}

// SetJobDefEnabled enables or disables a definition. A running daemon's
// scheduler reconciler picks the change up within a minute.
func (s *Store) SetJobDefEnabled(ctx context.Context, id int64, enabled bool) error {
	var kind domain.JobKind
	if err := s.db.QueryRowContext(ctx, `SELECT kind FROM job_definitions WHERE id=?`, id).Scan(&kind); err != nil {
		return err
	}
	if kind == domain.JobExternalCopy {
		return fmt.Errorf("use the confirmed external-copy workflow to change this schedule")
	}
	if kind == domain.JobReport {
		return ErrReportControls
	}
	result, err := s.db.ExecContext(ctx, "UPDATE job_definitions SET enabled=? WHERE id=? AND kind=? AND (kind<>? OR params<>'{}')", enabled, id, kind, domain.JobDNSForwarders)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return ErrJobEditConflict
	}
	return nil
}

// DeleteJobDef removes a definition; its past runs keep their history
// (job_runs.definition_id is ON DELETE SET NULL).
func (s *Store) DeleteJobDef(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM job_definitions WHERE id = ?`, id)
	return err
}

const jobDefCols = `id, name, kind, COALESCE(cron_expr, ''), target_selector, params, enabled`

func scanJobDef(row interface{ Scan(...any) error }) (domain.JobDefinition, error) {
	var d domain.JobDefinition
	var sel, params string
	if err := row.Scan(&d.ID, &d.Name, &d.Kind, &d.CronExpr, &sel, &params, &d.Enabled); err != nil {
		return d, err
	}
	if err := json.Unmarshal([]byte(sel), &d.Targets); err != nil {
		return d, err
	}
	if err := json.Unmarshal([]byte(params), &d.Params); err != nil {
		return d, err
	}
	return d, nil
}

// JobDefByID fetches one definition — the per-run params lookup, so a task
// doesn't have to scan the whole table for its own definition.
func (s *Store) JobDefByID(ctx context.Context, id int64) (domain.JobDefinition, error) {
	return scanJobDef(s.db.QueryRowContext(ctx,
		`SELECT `+jobDefCols+` FROM job_definitions WHERE id = ?`, id))
}

// ListJobDefs returns all definitions.
func (s *Store) ListJobDefs(ctx context.Context) ([]domain.JobDefinition, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+jobDefCols+` FROM job_definitions ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.JobDefinition
	for rows.Next() {
		d, err := scanJobDef(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// ResolveTargets expands a selector into device ids (union of explicit ids,
// group members, and tag matches; empty selector = every device).
func (s *Store) ResolveTargets(ctx context.Context, sel domain.TargetSelector) ([]int64, error) {
	devices, err := s.ListDevices(ctx)
	if err != nil {
		return nil, err
	}
	if len(sel.Devices) == 0 && len(sel.Groups) == 0 && len(sel.Tags) == 0 {
		ids := make([]int64, len(devices))
		for i, d := range devices {
			ids[i] = d.ID
		}
		return ids, nil
	}

	want := map[int64]bool{}
	for _, id := range sel.Devices {
		want[id] = true
	}
	tagSet := map[string]bool{}
	for _, t := range sel.Tags {
		tagSet[t] = true
	}
	for _, d := range devices {
		for _, t := range d.Tags {
			if tagSet[t] {
				want[d.ID] = true
			}
		}
	}
	if len(sel.Groups) > 0 {
		rows, err := s.db.QueryContext(ctx, `
			SELECT m.device_id FROM effective_group_members m
			JOIN device_groups g ON g.id = m.group_id
			WHERE g.name IN (SELECT value FROM json_each(?))`, jsonArr(sel.Groups))
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				return nil, err
			}
			want[id] = true
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}

	var ids []int64
	for _, d := range devices { // devices order keeps output deterministic
		if want[d.ID] {
			ids = append(ids, d.ID)
		}
	}
	return ids, nil
}

func jsonArr(ss []string) string {
	b, err := json.Marshal(ss)
	if err != nil {
		return "[]"
	}
	return string(b)
}
