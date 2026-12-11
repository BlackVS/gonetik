package sqlite

import (
	"context"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/robfig/cron/v3"
)

// BackupArtifact describes recorded metadata, not a verified restore point.
type BackupArtifact struct {
	Type      string    `json:"type"`
	ID        int64     `json:"id"`
	TakenAt   time.Time `json:"taken_at"`
	CheckedAt time.Time `json:"checked_at"`
}

type BackupScheduleCoverage struct {
	ID           int64      `json:"id"`
	Name         string     `json:"name"`
	Type         string     `json:"type"`
	Cron         string     `json:"cron"`
	Effective    bool       `json:"effective"`
	Status       string     `json:"status"`
	LastSuccess  time.Time  `json:"last_success"`
	NextDue      time.Time  `json:"next_due"`
	LatestResult *BackupRun `json:"latest_result,omitempty"`
	Pending      *BackupRun `json:"pending,omitempty"`
}

// BackupRun omits output/error bodies, which may contain sensitive export data.
type BackupRun struct {
	ID         int64           `json:"id"`
	Kind       domain.JobKind  `json:"kind"`
	State      domain.JobState `json:"state"`
	FinishedAt time.Time       `json:"finished_at"`
}

type DeviceBackupCoverage struct {
	DeviceID           int64                    `json:"device_id"`
	Name               string                   `json:"name"`
	Artifacts          []BackupArtifact         `json:"artifacts"`
	Schedules          []BackupScheduleCoverage `json:"schedules"`
	EffectiveSchedules int                      `json:"effective_schedules"`
	LastFailure        *BackupRun               `json:"last_failure,omitempty"`
}

type backupRunKey struct{ device, definition int64 }
type backupRunHistory struct {
	success domain.JobRun
	result  *BackupRun
	pending *BackupRun
}

// BackupCoverage evaluates every matching definition independently. Ad hoc or
// other-definition successes never satisfy a scheduled definition. Reads use
// metadata only and never connect to a router or open an encrypted backup blob.
func (s *Store) BackupCoverage(ctx context.Context, at time.Time) ([]DeviceBackupCoverage, error) {
	devices, err := s.ListDevices(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]DeviceBackupCoverage, 0, len(devices))
	index := make(map[int64]int, len(devices))
	for _, d := range devices {
		index[d.ID] = len(out)
		out = append(out, DeviceBackupCoverage{DeviceID: d.ID, Name: d.Name,
			Artifacts: []BackupArtifact{}, Schedules: []BackupScheduleCoverage{}})
	}
	artifacts, err := s.backupArtifacts(ctx)
	if err != nil {
		return nil, err
	}
	for id, list := range artifacts {
		if i, ok := index[id]; ok {
			out[i].Artifacts = list
		}
	}
	history, failures, err := s.backupRunHistory(ctx)
	if err != nil {
		return nil, err
	}
	for id, failure := range failures {
		if i, ok := index[id]; ok {
			out[i].LastFailure = failure
		}
	}
	defs, err := s.ListJobDefs(ctx)
	if err != nil {
		return nil, err
	}
	for _, def := range defs {
		if def.Kind != domain.JobConfigBackup && def.Kind != domain.JobBinaryBackup {
			continue
		}
		ids, err := s.ResolveTargets(ctx, def.Targets)
		if err != nil {
			return nil, err
		}
		for _, id := range ids {
			i, ok := index[id]
			if !ok {
				continue
			}
			coverage := evaluateBackupSchedule(def, history[backupRunKey{id, def.ID}], out[i].Artifacts, at)
			out[i].Schedules = append(out[i].Schedules, coverage)
			if coverage.Effective {
				out[i].EffectiveSchedules++
			}
		}
	}
	return out, nil
}

func evaluateBackupSchedule(def domain.JobDefinition, h backupRunHistory, artifacts []BackupArtifact, at time.Time) BackupScheduleCoverage {
	kind := "plain"
	if def.Kind == domain.JobBinaryBackup {
		kind = "binary"
	} else if def.Params["sensitive"] == "true" {
		kind = "sensitive"
	}
	c := BackupScheduleCoverage{ID: def.ID, Name: def.Name, Type: kind, Cron: def.CronExpr,
		LastSuccess: h.success.FinishedAt, LatestResult: h.result, Pending: h.pending}
	if !def.Enabled {
		c.Status = "disabled"
		return c
	}
	if def.CronExpr == "" {
		c.Status = "unscheduled"
		return c
	}
	schedule, err := cron.ParseStandard(def.CronExpr)
	if err != nil || schedule.Next(at.In(time.Local)).IsZero() {
		c.Status = "invalid_schedule"
		return c
	}
	c.Effective = true
	var artifact BackupArtifact
	for _, a := range artifacts {
		if a.Type == kind {
			artifact = a
			break
		}
	}
	if artifact.ID == 0 {
		c.Status = "no_backup"
		return c
	}
	if h.success.ID == 0 {
		c.Status = "no_success"
		return c
	}
	// A retained older row cannot stand in for the artifact from the successful
	// run. Unchanged exports update CheckedAt, while binary checks use TakenAt.
	if h.success.StartedAt.IsZero() || artifact.CheckedAt.Before(h.success.StartedAt) {
		c.Status = "backup_missing"
		return c
	}
	if _, interval := schedule.(cron.ConstantDelaySchedule); !interval {
		c.NextDue = schedule.Next(h.success.FinishedAt.In(time.Local))
	}
	if h.result != nil && h.result.State != domain.JobSucceeded {
		c.Status = "failed"
		return c
	}
	if c.NextDue.IsZero() {
		c.Status = "timing_unknown"
		return c
	}
	if !at.Before(c.NextDue) {
		c.Status = "overdue"
	} else {
		c.Status = "current"
	}
	return c
}

func (s *Store) backupArtifacts(ctx context.Context) (map[int64][]BackupArtifact, error) {
	// Rank in SQL so this read never loads configuration bodies or unbounded
	// revision histories. Both export modes remain visible independently.
	rows, err := s.db.QueryContext(ctx, `SELECT device_id, CASE sensitive WHEN 1 THEN 'sensitive' ELSE 'plain' END, id, taken_at, checked_at
		FROM config_snapshots WHERE id IN (
		 SELECT id FROM (SELECT id, ROW_NUMBER() OVER (PARTITION BY device_id, sensitive ORDER BY checked_at DESC, id DESC) AS n FROM config_snapshots) WHERE n = 1)
		UNION ALL
		SELECT device_id, 'binary', id, taken_at, taken_at FROM binary_backups WHERE id IN (
		 SELECT id FROM (SELECT id, ROW_NUMBER() OVER (PARTITION BY device_id ORDER BY taken_at DESC, id DESC) AS n FROM binary_backups) WHERE n = 1)
		ORDER BY 1, 2`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][]BackupArtifact{}
	for rows.Next() {
		var id int64
		var a BackupArtifact
		var taken, checked string
		if err := rows.Scan(&id, &a.Type, &a.ID, &taken, &checked); err != nil {
			return nil, err
		}
		a.TakenAt, _ = time.Parse(time.RFC3339, taken)
		a.CheckedAt, _ = time.Parse(time.RFC3339, checked)
		out[id] = append(out[id], a)
	}
	return out, rows.Err()
}

func (s *Store) backupRunHistory(ctx context.Context) (map[backupRunKey]backupRunHistory, map[int64]*BackupRun, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, COALESCE(device_id, 0), COALESCE(definition_id, 0), kind, state,
		COALESCE(started_at, ''), COALESCE(finished_at, '') FROM job_runs WHERE id IN (
		SELECT id FROM (SELECT id, ROW_NUMBER() OVER (
		 PARTITION BY device_id, definition_id, kind, state ORDER BY COALESCE(finished_at, queued_at) DESC, id DESC) AS n
		 FROM job_runs WHERE kind IN ('config_backup', 'binary_backup')) WHERE n = 1)`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	out := map[backupRunKey]backupRunHistory{}
	failures := map[int64]*BackupRun{}
	for rows.Next() {
		var r domain.JobRun
		var started, finished string
		if err := rows.Scan(&r.ID, &r.DeviceID, &r.DefinitionID, &r.Kind, &r.State, &started, &finished); err != nil {
			return nil, nil, err
		}
		r.StartedAt, _ = time.Parse(time.RFC3339, started)
		r.FinishedAt, _ = time.Parse(time.RFC3339, finished)
		v := &BackupRun{ID: r.ID, Kind: r.Kind, State: r.State, FinishedAt: r.FinishedAt}
		if r.State == domain.JobFailed && laterBackupResult(v, failures[r.DeviceID]) {
			failures[r.DeviceID] = v
		}
		if r.DefinitionID == 0 {
			continue
		}
		key := backupRunKey{r.DeviceID, r.DefinitionID}
		h := out[key]
		switch r.State {
		case domain.JobSucceeded:
			h.success = r
			fallthrough
		case domain.JobFailed, domain.JobCancelled:
			if laterBackupResult(v, h.result) {
				h.result = v
			}
		case domain.JobQueued, domain.JobRunning:
			if h.pending == nil || v.ID > h.pending.ID {
				h.pending = v
			}
		}
		out[key] = h
	}
	return out, failures, rows.Err()
}

func laterBackupResult(a, b *BackupRun) bool {
	return b == nil || a.FinishedAt.After(b.FinishedAt) || (a.FinishedAt.Equal(b.FinishedAt) && a.ID > b.ID)
}
