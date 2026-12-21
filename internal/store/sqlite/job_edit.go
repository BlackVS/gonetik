package sqlite

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/BlackVS/gonetik/internal/domain"
)

var ErrJobEditConflict = errors.New("job changed; reload the editor before saving")
var ErrJobEditBusy = errors.New("job has queued or running work; wait for it to finish before editing")
var ErrJobExportModeFixed = errors.New("export mode cannot change after run history exists; create a separate job for the other mode")
var ErrJobTargetMissing = errors.New("selected device or group no longer exists; reload and remove the unavailable target")

// JobDefinitionVersion is an opaque optimistic-lock token for the entire definition.
func JobDefinitionVersion(d domain.JobDefinition) string {
	b, _ := json.Marshal(d)
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

// EditJobDef preserves identity, kind, enabled state and history. Target validation
// and the active-run guard share the update transaction. External copies have
// immutable admitted intents; other workers read live definition parameters.
func (s *Store) EditJobDef(ctx context.Context, d domain.JobDefinition, version string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `UPDATE job_definitions SET enabled=enabled WHERE id=?`, d.ID); err != nil {
		return err
	}
	old, err := scanJobDef(tx.QueryRowContext(ctx, `SELECT `+jobDefCols+` FROM job_definitions WHERE id=?`, d.ID))
	if err != nil {
		return err
	}
	if version != JobDefinitionVersion(old) {
		return ErrJobEditConflict
	}
	if old.Kind == domain.JobDNSForwarders {
		return ErrJobEditConflict
	}
	d.Kind = old.Kind
	if err := validateReportDefinition(d); err != nil {
		return err
	}
	var active, history int
	if err = tx.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(state IN ('queued','running')),0) FROM job_runs WHERE definition_id=?`, d.ID).Scan(&history, &active); err != nil {
		return err
	}
	if active > 0 && old.Kind != domain.JobExternalCopy {
		return ErrJobEditBusy
	}
	if old.Kind == domain.JobConfigBackup && history > 0 && (old.Params["sensitive"] == "true") != (d.Params["sensitive"] == "true") {
		return ErrJobExportModeFixed
	}
	for _, id := range d.Targets.Devices {
		var found int
		if err = tx.QueryRowContext(ctx, `SELECT 1 FROM devices WHERE id=?`, id).Scan(&found); errors.Is(err, sql.ErrNoRows) {
			if old.Kind == domain.JobExternalCopy && slices.Contains(old.Targets.Devices, id) {
				continue
			}
			return ErrJobTargetMissing
		} else if err != nil {
			return err
		}
	}
	for _, name := range d.Targets.Groups {
		var found int
		if err = tx.QueryRowContext(ctx, `SELECT 1 FROM device_groups WHERE name=?`, name).Scan(&found); errors.Is(err, sql.ErrNoRows) {
			if old.Kind == domain.JobExternalCopy && slices.Contains(old.Targets.Groups, name) {
				continue
			}
			return ErrJobTargetMissing
		} else if err != nil {
			return err
		}
	}
	sel, err := json.Marshal(d.Targets)
	if err != nil {
		return err
	}
	params, err := json.Marshal(d.Params)
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE job_definitions SET name=?, cron_expr=?, target_selector=?, params=? WHERE id=?`, d.Name, d.CronExpr, string(sel), string(params), d.ID); err != nil {
		return err
	}
	return tx.Commit()
}
