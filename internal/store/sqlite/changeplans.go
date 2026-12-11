package sqlite

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

// CreateChangePlan inserts a change plan and its device slots (pending).
func (s *Store) CreateChangePlan(ctx context.Context, p domain.ChangePlan, deviceIDs []int64) (int64, error) {
	p.Kind = p.EffectiveKind()
	sel, _ := json.Marshal(deviceIDs)
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO change_plans (title, script, kind, target_selector, state, created_by, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		p.Title, p.Script, string(p.Kind), string(sel), domain.ChangeDraft, p.CreatedBy, now())
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	for _, did := range deviceIDs {
		if _, err := s.db.ExecContext(ctx,
			`INSERT INTO change_plan_devices (plan_id, device_id, state) VALUES (?, ?, ?)`,
			id, did, domain.ChangeDevPending); err != nil {
			return 0, err
		}
	}
	return id, nil
}

const planCols = `id, title, script, kind, state, created_by, created_at`

func scanPlan(row interface{ Scan(...any) error }) (domain.ChangePlan, error) {
	var p domain.ChangePlan
	var created string
	err := row.Scan(&p.ID, &p.Title, &p.Script, &p.Kind, &p.State, &p.CreatedBy, &created)
	if err != nil {
		return p, err
	}
	p.CreatedAt, _ = time.Parse(time.RFC3339, created)
	p.Kind = p.EffectiveKind()
	return p, nil
}

// GetChangePlan fetches one plan.
func (s *Store) GetChangePlan(ctx context.Context, id int64) (domain.ChangePlan, error) {
	return scanPlan(s.db.QueryRowContext(ctx, `SELECT `+planCols+` FROM change_plans WHERE id = ?`, id))
}

// ListChangePlans returns all plans, newest first.
func (s *Store) ListChangePlans(ctx context.Context) ([]domain.ChangePlan, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+planCols+` FROM change_plans ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.ChangePlan
	for rows.Next() {
		p, err := scanPlan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// SetChangePlanState updates a plan's state.
func (s *Store) SetChangePlanState(ctx context.Context, id int64, state domain.ChangePlanState) error {
	_, err := s.db.ExecContext(ctx, `UPDATE change_plans SET state = ? WHERE id = ?`, state, id)
	return err
}

// ClaimChangePlanState moves a plan to `to`, but only from one of the `from`
// states, and reports whether this caller is the one that moved it.
//
// Every transition that guards work on real devices goes through here, because
// a read-then-write cannot serialize anything: a double-clicked button, a
// retried REST call, or a second gonetik process all read the same state, all
// pass the gate, and all proceed — running a non-idempotent script twice, or
// restoring and rebooting a router twice. The check and the write must be one
// statement, and the loser must be told, not silently allowed.
func (s *Store) ClaimChangePlanState(ctx context.Context, id int64, from []domain.ChangePlanState, to domain.ChangePlanState) (bool, error) {
	if len(from) == 0 {
		return false, fmt.Errorf("claim change plan %d: no source states given", id)
	}
	args := []any{to, id}
	placeholders := make([]string, len(from))
	for i, st := range from {
		placeholders[i] = "?"
		args = append(args, st)
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE change_plans SET state = ? WHERE id = ? AND state IN (`+strings.Join(placeholders, ",")+`)`,
		args...)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// RecoverInterruptedChangePlans lands plans left mid-flight by a crash: a plan
// still marked applying or rolling_back has no routine behind it, and both are
// states nothing else may transition out of — so without this a killed daemon
// strands the plan forever, un-appliable and un-rollbackable. It becomes
// failed, which is the truth (the per-device rows already record exactly how
// far the run got) and is a state the operator can act on. Called at boot,
// beside RequeueStale, for the same reason and with the same honesty.
func (s *Store) RecoverInterruptedChangePlans(ctx context.Context) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE change_plans SET state = ? WHERE state IN (?, ?)`,
		domain.ChangeFailed, domain.ChangeApplying, domain.ChangeRollingBack)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ChangePlanDevices returns a plan's device slots.
func (s *Store) ChangePlanDevices(ctx context.Context, planID int64) ([]domain.ChangePlanDevice, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT plan_id, device_id, preview_diff, COALESCE(pre_snapshot_id,0),
		        COALESCE(pre_binary_backup_id,0), state, error, watchdog_warning
		 FROM change_plan_devices WHERE plan_id = ? ORDER BY device_id`, planID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.ChangePlanDevice
	for rows.Next() {
		var d domain.ChangePlanDevice
		if err := rows.Scan(&d.PlanID, &d.DeviceID, &d.PreviewDiff, &d.PreSnapshotID,
			&d.PreBinaryBackupID, &d.State, &d.Error, &d.WatchdogWarning); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// SaveChangePlanPreview publishes all device previews and apply eligibility
// together. An apply claim that wins first prevents every preview write,
// including writes that would otherwise replace recorded execution results.
func (s *Store) SaveChangePlanPreview(ctx context.Context, planID int64, previews map[int64]string) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx,
		`UPDATE change_plans SET state = ? WHERE id = ? AND state IN (?, ?)`,
		domain.ChangePreviewed, planID, domain.ChangeDraft, domain.ChangePreviewed)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil || n == 0 {
		return false, err
	}
	for deviceID, preview := range previews {
		res, err := tx.ExecContext(ctx,
			`UPDATE change_plan_devices SET preview_diff = ?, state = ? WHERE plan_id = ? AND device_id = ?`,
			preview, domain.ChangeDevPreviewed, planID, deviceID)
		if err != nil {
			return false, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return false, err
		}
		if n != 1 {
			return false, fmt.Errorf("preview device %d is not in change plan %d", deviceID, planID)
		}
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// SetChangePlanDeviceResult records the outcome of applying to one device.
// warning carries a watchdog that could not be armed or — the dangerous case —
// could not be disarmed after a successful apply, in which case the device
// will restore its pre-change state and reboot at the window's end. It is
// stored beside the state it contradicts, not just logged.
func (s *Store) SetChangePlanDeviceResult(ctx context.Context, planID, deviceID int64, state domain.ChangeDeviceState, preSnap, preBackup int64, errMsg, warning string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE change_plan_devices
		 SET state = ?, pre_snapshot_id = ?, pre_binary_backup_id = ?, error = ?, watchdog_warning = ?
		 WHERE plan_id = ? AND device_id = ?`,
		state, nullID(preSnap), nullID(preBackup), errMsg, warning, planID, deviceID)
	return err
}
