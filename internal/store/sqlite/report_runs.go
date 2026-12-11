package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"

	"github.com/robfig/cron/v3"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/notify"
)

const MaxReportDevices = 100

var ErrReportControls = errors.New("use the confirmed report controls in Tasks > Jobs to enable or disable this schedule")

func validateReportDefinition(d domain.JobDefinition) error {
	if d.Kind != domain.JobReport {
		return nil
	}
	if len(d.Name) == 0 || len(d.Name) > 100 {
		return errors.New("report name must contain 1–100 bytes")
	}
	if !strings.HasPrefix(d.CronExpr, "CRON_TZ=UTC ") || len(strings.Fields(d.CronExpr)) != 6 {
		return errors.New("report schedule must use five cron fields with CRON_TZ=UTC")
	}
	if _, err := cron.ParseStandard(d.CronExpr); err != nil {
		return err
	}
	_, err := ReportOptions(d.Params)
	return err
}

func (s *Store) SetReportEnabled(ctx context.Context, id int64, version string, enabled bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `UPDATE job_definitions SET enabled=enabled WHERE id=?`, id); err != nil {
		return err
	}
	d, err := scanJobDef(tx.QueryRowContext(ctx, `SELECT `+jobDefCols+` FROM job_definitions WHERE id=?`, id))
	if err != nil {
		return err
	}
	if d.Kind != domain.JobReport || JobDefinitionVersion(d) != version {
		return ErrJobEditConflict
	}
	if err = validateReportDefinition(d); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE job_definitions SET enabled=? WHERE id=?`, enabled, id); err != nil {
		return err
	}
	return tx.Commit()
}

// Coverage aggregation is metadata-only but currently installation-wide. Bound
// the cross-product before using it; never silently omit matching schedules.
func (s *Store) CheckReportCoverageBounds(ctx context.Context) error {
	var devices, definitions int
	err := s.db.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM devices), (SELECT COUNT(*) FROM job_definitions)`).Scan(&devices, &definitions)
	if err != nil {
		return err
	}
	if devices > 1000 || definitions > 100 {
		return errors.New("backup report coverage currently supports installations with at most 1000 devices and 100 task definitions")
	}
	return nil
}

type ReportIntent struct {
	Name       string
	Devices    []int64
	Identities map[int64]string
	Sections   []string
	Recipients []string
}

func ReportOptions(params map[string]string) (ReportIntent, error) {
	var r ReportIntent
	var err error
	r.Recipients, err = notify.ReportRecipients(params["recipients"])
	if err != nil {
		return r, err
	}
	seen := map[string]bool{}
	for _, section := range strings.Split(params["sections"], ",") {
		if (section != "security" && section != "backups" && section != "storage") || seen[section] {
			return r, errors.New("choose distinct Security, Backup health or Storage health report sections")
		}
		seen[section] = true
		r.Sections = append(r.Sections, section)
	}
	return r, nil
}

// EnqueueReport freezes scope and recipients in the same transaction as the
// definition-version check. A callback cannot admit an edited/disabled task.
// A scheduled scope refusal returns the recorded failed run ID, false and an
// error. Manual refusals and storage failures return no run ID.
func (s *Store) EnqueueReport(ctx context.Context, id int64, version string, scheduled bool) (int64, bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, false, err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `UPDATE job_definitions SET enabled=enabled WHERE id=?`, id); err != nil {
		return 0, false, err
	}
	d, err := scanJobDef(tx.QueryRowContext(ctx, `SELECT `+jobDefCols+` FROM job_definitions WHERE id=?`, id))
	if err != nil {
		return 0, false, err
	}
	if d.Kind != domain.JobReport || JobDefinitionVersion(d) != version || (scheduled && !d.Enabled) {
		return 0, false, ErrJobEditConflict
	}
	intent, err := ReportOptions(d.Params)
	if err != nil {
		return 0, false, err
	}
	intent.Name = d.Name
	intent.Identities = map[int64]string{}
	var existing int64
	err = tx.QueryRowContext(ctx, `SELECT id FROM job_runs WHERE definition_id=? AND kind='report' AND state IN ('queued','running') LIMIT 1`, id).Scan(&existing)
	if err == nil {
		return existing, false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, false, err
	}
	refuseScope := func(reason string) (int64, bool, error) {
		refusal := errors.New(reason)
		if !scheduled {
			return 0, false, refusal
		}
		stamp := now()
		res, err := tx.ExecContext(ctx, `INSERT INTO job_runs(definition_id,kind,device_id,state,queued_at,finished_at,error) VALUES(?,'report',NULL,'failed',?,?,?)`, id, stamp, stamp, "Scheduled report was not queued: "+reason)
		if err != nil {
			return 0, false, err
		}
		run, err := res.LastInsertId()
		if err != nil {
			return 0, false, err
		}
		if err = tx.Commit(); err != nil {
			return 0, false, err
		}
		return run, false, refusal
	}
	if d.Params["sections"] != "storage" {
		selected, _ := json.Marshal(d.Targets.Devices)
		all := len(d.Targets.Devices)+len(d.Targets.Groups)+len(d.Targets.Tags) == 0
		rows, err := tx.QueryContext(ctx, `SELECT d.id,d.instance_id FROM devices d WHERE ? OR d.id IN (SELECT value FROM json_each(?))
 OR EXISTS(SELECT 1 FROM effective_group_members m JOIN device_groups g ON g.id=m.group_id WHERE m.device_id=d.id AND g.name IN (SELECT value FROM json_each(?)))
 OR EXISTS(SELECT 1 FROM json_each(d.tags) t WHERE t.value IN (SELECT value FROM json_each(?))) ORDER BY d.id LIMIT ?`, all, string(selected), jsonArr(d.Targets.Groups), jsonArr(d.Targets.Tags), MaxReportDevices+1)
		if err != nil {
			return 0, false, err
		}
		for rows.Next() {
			var device int64
			var identity string
			if err = rows.Scan(&device, &identity); err != nil {
				rows.Close()
				return 0, false, err
			}
			intent.Devices = append(intent.Devices, device)
			intent.Identities[device] = identity
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return 0, false, err
		}
		if len(intent.Devices) > MaxReportDevices {
			return refuseScope("report scope exceeds 100 devices; select a smaller group")
		}
		if len(intent.Devices) == 0 && (strings.Contains(d.Params["sections"], "security") || strings.Contains(d.Params["sections"], "backups")) {
			return refuseScope("report scope has no devices")
		}
	}
	encoded, err := json.Marshal(intent)
	if err != nil {
		return 0, false, err
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO job_runs(definition_id,kind,device_id,state,queued_at) VALUES(?,'report',NULL,'queued',?)`, id, now())
	if err != nil {
		return 0, false, err
	}
	run, err := res.LastInsertId()
	if err != nil {
		return 0, false, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO report_runs(run_id,intent) VALUES(?,?)`, run, string(encoded)); err != nil {
		return 0, false, err
	}
	if err = tx.Commit(); err != nil {
		return 0, false, err
	}
	return run, true, nil
}

func (s *Store) ReportRun(ctx context.Context, id int64) (ReportIntent, bool, error) {
	var r ReportIntent
	var raw string
	var started bool
	err := s.db.QueryRowContext(ctx, `SELECT intent,send_started FROM report_runs WHERE run_id=?`, id).Scan(&raw, &started)
	if err == nil {
		err = json.Unmarshal([]byte(raw), &r)
	}
	return r, started, err
}

// StartReportSend is a durable fence, set before SMTP. Restarting cannot submit
// a second copy even if the relay accepted the first just before a crash.
func (s *Store) StartReportSend(ctx context.Context, id int64) error {
	r, err := s.db.ExecContext(ctx, `UPDATE report_runs SET send_started=1 WHERE run_id=? AND send_started=0 AND EXISTS(SELECT 1 FROM job_runs WHERE id=? AND state='running')`, id, id)
	if err != nil {
		return err
	}
	n, err := r.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return errors.New("report send already started or run is no longer active; automatic resend refused")
	}
	return nil
}

// ReportSuspension describes committed changes, not SMTP delivery outcomes.
type ReportSuspension struct {
	DisabledSchedules int64 `json:"disabled_schedules"`
	CancelledRuns     int64 `json:"cancelled_runs"`
	SubmissionStarted int64 `json:"submission_started"`
}

// SuspendReports requires offline ownership so no worker can submit a report
// between disabling its schedule and cancelling its admitted run.
func (s *Store) SuspendReports(ctx context.Context) (ReportSuspension, error) {
	var out ReportSuspension
	if !s.owner.Exclusive() {
		return out, errors.New("report suspension requires exclusive state ownership; stop the service first")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE job_definitions SET enabled=0 WHERE kind='report' AND enabled=1`)
	if err != nil {
		return ReportSuspension{}, err
	}
	out.DisabledSchedules, err = res.RowsAffected()
	if err != nil {
		return ReportSuspension{}, err
	}
	err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM job_runs j JOIN report_runs r ON r.run_id=j.id WHERE j.kind='report' AND j.state IN ('queued','running') AND r.send_started=1`).Scan(&out.SubmissionStarted)
	if err != nil {
		return ReportSuspension{}, err
	}
	res, err = tx.ExecContext(ctx, `UPDATE job_runs SET state='cancelled',finished_at=?,error=CASE WHEN EXISTS(SELECT 1 FROM report_runs r WHERE r.run_id=job_runs.id AND r.send_started=1) THEN 'Offline report suspension: prior SMTP submission may have been accepted; check relay or inbox before sending again.' ELSE 'Cancelled by offline report suspension before service startup.' END WHERE kind='report' AND state IN ('queued','running')`, now())
	if err != nil {
		return ReportSuspension{}, err
	}
	out.CancelledRuns, err = res.RowsAffected()
	if err != nil {
		return ReportSuspension{}, err
	}
	if out.DisabledSchedules+out.CancelledRuns > 0 {
		detail, err := json.Marshal(out)
		if err != nil {
			return ReportSuspension{}, err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO audit_log(at,actor,action,detail,mutating) VALUES(?,'cli','report.suspended_offline',?,1)`, now(), string(detail)); err != nil {
			return ReportSuspension{}, err
		}
	}
	if err = tx.Commit(); err != nil {
		return ReportSuspension{}, err
	}
	return out, nil
}
