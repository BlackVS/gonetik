package sqlite

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/robfig/cron/v3"
)

// ReconcileBackupOverdue observes calendar slots that have fully elapsed.
// Current-minute slots are left to the scheduler before declaring missing work.
// Pending budgets include normal execution, retries and dispatcher ticks, not
// an operator grace period. Interval phases are not durable and are excluded.
// Unavailable schedules lose their deadline anchor just like disabled ones.
func (s *Store) ReconcileBackupOverdue(ctx context.Context, at time.Time, pendingBudgets map[domain.JobKind]time.Duration, unavailable ...domain.JobKind) error {
	defs, err := s.ListJobDefs(ctx)
	if err != nil {
		return err
	}
	for _, def := range defs {
		schedule, parseErr := cron.ParseStandard(def.CronExpr)
		_, interval := schedule.(cron.ConstantDelaySchedule)
		backup := def.Kind == domain.JobConfigBackup || def.Kind == domain.JobBinaryBackup || def.Kind == domain.JobExternalCopy
		eligible := def.Enabled && backup && !slices.Contains(unavailable, def.Kind) && parseErr == nil && !interval
		if eligible {
			eligible = !schedule.Next(at.In(time.Local)).IsZero()
		}
		if !eligible {
			if _, err := s.db.ExecContext(ctx, `UPDATE backup_schedule_watch SET fingerprint = '' WHERE definition_id = ?`, def.ID); err != nil {
				return err
			}
			continue
		}
		budget := pendingBudgets[def.Kind]
		if budget <= 0 {
			return fmt.Errorf("missing pending budget for %s", def.Kind)
		}
		var ids []int64
		if def.Kind == domain.JobExternalCopy {
			ids, err = s.ResolveCopyTargets(ctx, def.Targets)
		} else {
			ids, err = s.ResolveTargets(ctx, def.Targets)
		}
		if err != nil {
			return err
		}
		if err := s.invalidateUnselectedWatches(ctx, def.ID, ids); err != nil {
			return err
		}
		for _, id := range ids {
			if err := s.observeBackupDeadline(ctx, def, id, schedule, at, budget); err != nil {
				return err
			}
		}
	}
	return nil
}

func backupWatchFingerprint(def domain.JobDefinition) string {
	if def.Kind == domain.JobExternalCopy {
		return JobDefinitionVersion(def)
	}
	body, _ := json.Marshal(struct {
		Kind    domain.JobKind
		Cron    string
		Targets domain.TargetSelector
		Params  map[string]string
	}{def.Kind, def.CronExpr, def.Targets, def.Params})
	return string(body)
}

func (s *Store) invalidateUnselectedWatches(ctx context.Context, defID int64, selected []int64) error {
	rows, err := s.db.QueryContext(ctx, `SELECT device_id FROM backup_schedule_watch WHERE definition_id = ?`, defID)
	if err != nil {
		return err
	}
	wanted := map[int64]bool{}
	for _, id := range selected {
		wanted[id] = true
	}
	var removed []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		if !wanted[id] {
			removed = append(removed, id)
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, id := range removed {
		if _, err := s.db.ExecContext(ctx, `UPDATE backup_schedule_watch SET fingerprint = '' WHERE definition_id = ? AND device_id = ?`, defID, id); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) observeBackupDeadline(ctx context.Context, def domain.JobDefinition, deviceID int64, schedule cron.Schedule, at time.Time, pendingBudget time.Duration) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stamp := at.UTC().Format(time.RFC3339)
	fingerprint := backupWatchFingerprint(def)
	// Write first to serialize with terminal outcomes and other evaluators before
	// reading current history. A deferred read-then-write transaction can race.
	result, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO backup_schedule_watch(device_id, definition_id, fingerprint, anchor_at) VALUES (?, ?, ?, ?)`, deviceID, def.ID, fingerprint, stamp)
	if err != nil {
		return err
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		return err
	}
	current, err := scanJobDef(tx.QueryRowContext(ctx, `SELECT `+jobDefCols+` FROM job_definitions WHERE id = ?`, def.ID))
	if err != nil {
		return err
	}
	if !current.Enabled || backupWatchFingerprint(current) != fingerprint {
		return nil
	}
	var storedFingerprint, anchorText, successText, deviceName string
	if err := tx.QueryRowContext(ctx, `SELECT fingerprint, anchor_at FROM backup_schedule_watch WHERE device_id = ? AND definition_id = ?`, deviceID, def.ID).Scan(&storedFingerprint, &anchorText); err != nil {
		return err
	}
	provenance := ""
	if def.Kind == domain.JobExternalCopy {
		// A manually requested copy never satisfies a scheduled deadline. Restrict
		// history to the recipe generation that the operator currently enabled.
		provenance = ` AND id IN (SELECT run_id FROM external_copies WHERE json_extract(intent,'$.scheduled')=1 AND json_extract(intent,'$.definition_version')='` + JobDefinitionVersion(def) + `')`
	}
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(finished_at), '') FROM job_runs WHERE device_id = ? AND definition_id = ? AND kind = ? AND state = 'succeeded'`+provenance, deviceID, def.ID, def.Kind).Scan(&successText); err != nil {
		return err
	}
	success, _ := time.Parse(time.RFC3339, successText)
	anchor, _ := time.Parse(time.RFC3339, anchorText)
	if storedFingerprint != fingerprint {
		anchor = at
	} else if inserted > 0 && !success.IsZero() {
		anchor = success
	}
	if _, err := tx.ExecContext(ctx, `UPDATE backup_schedule_watch SET fingerprint = ?, anchor_at = ? WHERE device_id = ? AND definition_id = ?`, fingerprint, anchor.UTC().Format(time.RFC3339), deviceID, def.ID); err != nil {
		return err
	}
	if success.After(anchor) {
		anchor = success
	}
	due := schedule.Next(anchor.In(time.Local))
	if due.IsZero() || !due.Before(at.Truncate(time.Minute)) {
		return tx.Commit()
	}
	var pending int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM job_runs WHERE device_id = ? AND definition_id = ? AND kind = ? AND state IN ('queued','running') AND queued_at > ?`+provenance, deviceID, def.ID, def.Kind, at.Add(-pendingBudget).UTC().Format(time.RFC3339)).Scan(&pending); err != nil {
		return err
	}
	if pending > 0 {
		return tx.Commit()
	}
	if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO backup_alert_state(device_id, definition_id, last_success) VALUES (?, ?, ?)`, deviceID, def.ID, successText); err != nil {
		return err
	}
	result, err = tx.ExecContext(ctx, `UPDATE backup_alert_state SET failed = 1, last_success = ? WHERE device_id = ? AND definition_id = ? AND failed = 0`, successText, deviceID, def.ID)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed == 0 {
		return tx.Commit()
	}
	if err := tx.QueryRowContext(ctx, `SELECT name FROM devices WHERE id = ?`, deviceID).Scan(&deviceName); err != nil {
		return err
	}
	var runID int64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(id),0) FROM job_runs WHERE device_id = ? AND definition_id = ? AND kind = ?`+provenance, deviceID, def.ID, def.Kind).Scan(&runID); err != nil {
		return err
	}
	backupType := "plain"
	if def.Kind == domain.JobExternalCopy {
		backupType = "external_copy"
	} else if def.Kind == domain.JobBinaryBackup {
		backupType = "binary"
	} else if def.Params["sensitive"] == "true" {
		backupType = "sensitive"
	}
	reason := "Scheduled backup is overdue. Check daemon scheduling, the job queue and device reachability."
	if def.Kind == domain.JobExternalCopy {
		reason = "Scheduled external copy is overdue after its finite execution budget. Check the copy history, local staging, destination and daemon scheduling."
	}
	if err := insertBackupAlert(ctx, tx, BackupAlert{DeviceID: deviceID, DefinitionID: def.ID, RunID: runID, Type: "backup_overdue", BackupType: backupType, Device: deviceName, At: at, LastSuccess: success, DueAt: &due, Reason: reason}); err != nil {
		return err
	}
	return tx.Commit()
}
