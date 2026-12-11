package sqlite

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/robfig/cron/v3"
)

// CopyCoverage is metadata only. No credentials, archive bodies or remote reads
// are needed to display the evidence already recorded by the worker.
type CopyCoverage struct {
	ID                      int64
	Name, Status, Kinds     string
	Enabled                 bool
	NextDue                 time.Time
	LatestRun               int64
	LatestState             string
	VerifiedRun             int64
	VerifiedAt, RetainUntil time.Time
	VerifiedKinds           string
	ProtectionExpired       bool
	DestinationID           int64
}

type copyObservation struct {
	Device, Definition, Run int64
	State, Version, Kinds   string
	Scheduled               bool
	VerifiedAt, RetainUntil time.Time
}

// ExternalCopyCoverage ranks history in SQL, retaining only the latest run,
// latest scheduled run and latest verified copy for each device/definition.
func (s *Store) ExternalCopyCoverage(ctx context.Context, at time.Time) (map[int64][]CopyCoverage, error) {
	rows, err := s.db.QueryContext(ctx, `WITH ranked AS (
 SELECT c.device_id,c.definition_id,c.run_id,r.state,
 json_extract(c.intent,'$.definition_version') AS version,
 COALESCE(json_extract(c.intent,'$.scheduled'),0) AS scheduled,
 COALESCE(json_extract(c.intent,'$.kinds'),'[]') AS kinds,
 CASE WHEN json_valid(c.transfer_receipt) THEN json_extract(c.transfer_receipt,'$.verified_at') END AS verified,
 CASE WHEN json_valid(c.transfer_receipt) THEN json_extract(c.transfer_receipt,'$.retain_until') END AS retained,
 ROW_NUMBER() OVER(PARTITION BY c.device_id,c.definition_id ORDER BY c.run_id DESC) AS latest,
 ROW_NUMBER() OVER(PARTITION BY c.device_id,c.definition_id,COALESCE(json_extract(c.intent,'$.scheduled'),0) ORDER BY c.run_id DESC) AS scheduled_latest,
 ROW_NUMBER() OVER(PARTITION BY c.device_id,c.definition_id,c.phase ORDER BY c.run_id DESC) AS verified_latest,
 c.phase
 FROM external_copies c JOIN job_runs r ON r.id=c.run_id
 JOIN devices d ON d.id=c.device_id AND d.instance_id=json_extract(c.intent,'$.device.instance_id')
 JOIN job_definitions j ON j.id=c.definition_id AND j.kind='external_copy'
 ) SELECT device_id,definition_id,run_id,state,COALESCE(version,''),scheduled,kinds,COALESCE(verified,''),COALESCE(retained,'')
 FROM ranked WHERE latest=1 OR (scheduled=1 AND scheduled_latest=1) OR (phase='verified' AND verified_latest=1) ORDER BY run_id DESC`)
	if err != nil {
		return nil, err
	}
	history := map[backupRunKey][]copyObservation{}
	for rows.Next() {
		var o copyObservation
		var verified, retained string
		if err = rows.Scan(&o.Device, &o.Definition, &o.Run, &o.State, &o.Version, &o.Scheduled, &o.Kinds, &verified, &retained); err != nil {
			rows.Close()
			return nil, err
		}
		o.VerifiedAt, _ = time.Parse(time.RFC3339Nano, verified)
		o.RetainUntil, _ = time.Parse(time.RFC3339Nano, retained)
		key := backupRunKey{o.Device, o.Definition}
		history[key] = append(history[key], o)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	defs, err := s.ListJobDefs(ctx)
	if err != nil {
		return nil, err
	}
	// The scheduler's persisted baseline lets a never-run task become overdue
	// without inventing an activation time when the dashboard is opened.
	watchRows, err := s.db.QueryContext(ctx, `SELECT device_id,definition_id,fingerprint,anchor_at FROM backup_schedule_watch`)
	if err != nil {
		return nil, err
	}
	type watch struct {
		version string
		at      time.Time
	}
	watches := map[backupRunKey]watch{}
	for watchRows.Next() {
		var key backupRunKey
		var w watch
		var stamp string
		if err = watchRows.Scan(&key.device, &key.definition, &w.version, &stamp); err != nil {
			watchRows.Close()
			return nil, err
		}
		w.at, _ = time.Parse(time.RFC3339, stamp)
		watches[key] = w
	}
	err = watchRows.Err()
	watchRows.Close()
	if err != nil {
		return nil, err
	}
	out := map[int64][]CopyCoverage{}
	for _, def := range defs {
		if def.Kind != domain.JobExternalCopy {
			continue
		}
		ids, err := s.ResolveCopyTargets(ctx, def.Targets)
		if err != nil {
			return nil, err
		}
		for _, id := range ids {
			key := backupRunKey{id, def.ID}
			c := evaluateCopyCoverage(def, history[key], at)
			if w := watches[key]; c.Status == "never_run" && w.version == JobDefinitionVersion(def) && !w.at.IsZero() {
				schedule, _ := cron.ParseStandard(def.CronExpr)
				c.NextDue = schedule.Next(w.at.UTC())
				if !c.NextDue.IsZero() && !at.Before(c.NextDue) {
					c.Status = "overdue"
				}
			}
			out[id] = append(out[id], c)
		}
	}
	return out, nil
}

func evaluateCopyCoverage(def domain.JobDefinition, history []copyObservation, at time.Time) CopyCoverage {
	c := CopyCoverage{ID: def.ID, Name: def.Name, Enabled: def.Enabled, Kinds: def.Params["kinds"], Status: "never_run"}
	// Destination IDs are stored as decimal strings in the recipe.
	c.DestinationID, _ = strconv.ParseInt(def.Params["destination_id"], 10, 64)
	var scheduled *copyObservation
	for i := range history {
		o := &history[i]
		if c.LatestRun == 0 {
			c.LatestRun, c.LatestState = o.Run, o.State
		}
		if c.VerifiedRun == 0 && !o.VerifiedAt.IsZero() && o.RetainUntil.After(o.VerifiedAt) {
			c.VerifiedRun, c.VerifiedAt, c.RetainUntil = o.Run, o.VerifiedAt, o.RetainUntil
			var kinds []string
			if json.Unmarshal([]byte(o.Kinds), &kinds) == nil {
				c.VerifiedKinds = strings.Join(kinds, ", ")
			}
		}
		if scheduled == nil && o.Scheduled && o.Version == JobDefinitionVersion(def) {
			scheduled = o
		}
	}
	c.ProtectionExpired = c.VerifiedRun != 0 && !c.RetainUntil.After(at)
	if !def.Enabled {
		c.Status = "disabled"
		return c
	}
	schedule, err := cron.ParseStandard(def.CronExpr)
	if err != nil {
		c.Status = "invalid_schedule"
		return c
	}
	if _, interval := schedule.(cron.ConstantDelaySchedule); interval {
		c.Status = "timing_unknown"
		return c
	}
	c.NextDue = schedule.Next(at.UTC())
	if c.NextDue.IsZero() {
		c.Status = "invalid_schedule"
		return c
	}
	if scheduled == nil {
		return c
	}
	switch scheduled.State {
	case "failed", "cancelled":
		c.Status = "failed"
	case "queued", "running":
		c.Status = scheduled.State
	case "succeeded":
		if scheduled.VerifiedAt.IsZero() || !scheduled.RetainUntil.After(scheduled.VerifiedAt) {
			c.Status = "unverified"
			break
		}
		c.NextDue = schedule.Next(scheduled.VerifiedAt.UTC())
		c.Status = "current"
		if !at.Before(c.NextDue) {
			c.Status = "overdue"
		}
	default:
		c.Status = "unverified"
	}
	return c
}
