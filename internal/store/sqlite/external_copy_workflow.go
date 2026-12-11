package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

func (s *Store) ExternalCopyDefinitions(ctx context.Context, limit, offset int) ([]domain.JobDefinition, int, error) {
	if limit < 1 || limit > 100 || offset < 0 {
		return nil, 0, errors.New("invalid page")
	}
	return pageList(ctx, s, `SELECT COUNT(*) FROM job_definitions WHERE kind='external_copy'`, `SELECT `+jobDefCols+` FROM job_definitions WHERE kind='external_copy' ORDER BY id DESC LIMIT ? OFFSET ?`, scanJobDef, limit, offset)
}

func (s *Store) ExternalCopyRuns(ctx context.Context, definitionID int64, limit, offset int) ([]domain.JobRun, int, error) {
	if limit < 1 || limit > 100 || offset < 0 {
		return nil, 0, errors.New("invalid page")
	}
	where := `kind='external_copy' AND (?=0 OR id IN (SELECT run_id FROM external_copies WHERE definition_id=?))`
	return pageList(ctx, s, `SELECT COUNT(*) FROM job_runs WHERE `+where, `SELECT `+runCols+` FROM job_runs WHERE `+where+` ORDER BY id DESC LIMIT ? OFFSET ?`, scanRun, limit, offset, definitionID, definitionID)
}

type CopyTargetChoice struct{ Value, Label string }

// Choices never load the fleet's configurations or credentials into a form.
func (s *Store) CopyTargetChoices(ctx context.Context, kind, search string, limit, offset int) ([]CopyTargetChoice, int, error) {
	return s.copyTargetChoices(ctx, 0, kind, search, limit, offset)
}

func (s *Store) CopyDefinitionTargetChoices(ctx context.Context, id int64, kind, search string, limit, offset int) ([]CopyTargetChoice, int, error) {
	return s.copyTargetChoices(ctx, id, kind, search, limit, offset)
}

func (s *Store) copyTargetChoices(ctx context.Context, id int64, kind, search string, limit, offset int) ([]CopyTargetChoice, int, error) {
	if limit < 1 || limit > 100 || offset < 0 || len(search) > 200 {
		return nil, 0, errors.New("invalid target page")
	}
	var source string
	switch kind {
	case "devices":
		source = `SELECT CAST(id AS TEXT) AS value,name AS label FROM devices`
	case "groups":
		source = `SELECT name AS value,name AS label FROM device_groups`
	case "tags":
		source = `SELECT DISTINCT CAST(j.value AS TEXT) AS value,CAST(j.value AS TEXT) AS label FROM devices d,json_each(d.tags) j`
	default:
		return nil, 0, errors.New("invalid target kind")
	}
	// Keep unavailable selections removable without loading the entire fleet.
	selected := `SELECT CAST(j.value AS TEXT) AS value, CAST(j.value AS TEXT) AS label FROM job_definitions d,json_each(d.target_selector,'$.` + kind + `') j WHERE d.id=` + strconv.FormatInt(id, 10)
	if kind == "devices" {
		selected = `SELECT CAST(j.value AS TEXT) AS value, COALESCE(v.name,'Unavailable device #'||j.value) AS label FROM job_definitions d,json_each(d.target_selector,'$.devices') j LEFT JOIN devices v ON v.id=j.value WHERE d.id=` + strconv.FormatInt(id, 10)
	}
	source += ` UNION ` + selected
	scan := func(row interface{ Scan(...any) error }) (CopyTargetChoice, error) {
		var c CopyTargetChoice
		err := row.Scan(&c.Value, &c.Label)
		return c, err
	}
	return pageList(ctx, s, `SELECT COUNT(*) FROM (`+source+`) WHERE instr(lower(label),lower(?))>0`, `SELECT value,label FROM (`+source+`) WHERE instr(lower(label),lower(?))>0 ORDER BY label,value LIMIT ? OFFSET ?`, scan, limit, offset, search)
}

// Only IDs are materialized for a firing. Empty selection intentionally matches
// nothing for external copies; it must never silently turn into the whole fleet.
func (s *Store) ResolveCopyTargets(ctx context.Context, sel domain.TargetSelector) ([]int64, error) {
	ids, _ := json.Marshal(sel.Devices)
	rows, err := s.db.QueryContext(ctx, `SELECT d.id FROM devices d WHERE d.id IN (SELECT value FROM json_each(?)) OR EXISTS(SELECT 1 FROM json_each(d.tags) t WHERE t.value IN (SELECT value FROM json_each(?))) OR EXISTS(SELECT 1 FROM effective_group_members m JOIN device_groups g ON g.id=m.group_id WHERE m.device_id=d.id AND g.name IN (SELECT value FROM json_each(?))) ORDER BY d.id`, string(ids), jsonArr(sel.Tags), jsonArr(sel.Groups))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []int64
	for rows.Next() {
		var id int64
		if err = rows.Scan(&id); err != nil {
			return nil, err
		}
		result = append(result, id)
	}
	return result, rows.Err()
}

func (s *Store) SetExternalCopyEnabled(ctx context.Context, id int64, version string, enabled bool, destinationID, revision int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Serialize edits before checking the version and destination snapshot.
	if _, err = tx.ExecContext(ctx, `UPDATE job_definitions SET enabled=enabled WHERE id=?`, id); err != nil {
		return err
	}
	def, err := scanJobDef(tx.QueryRowContext(ctx, `SELECT `+jobDefCols+` FROM job_definitions WHERE id=?`, id))
	if err != nil {
		return err
	}
	if def.Kind != domain.JobExternalCopy || JobDefinitionVersion(def) != version {
		return ErrJobEditConflict
	}
	if enabled {
		var current int64
		if def.Params["destination_id"] != strconv.FormatInt(destinationID, 10) {
			return ErrJobEditConflict
		}
		if err = tx.QueryRowContext(ctx, `SELECT revision FROM s3_destinations WHERE id=?`, destinationID).Scan(&current); err != nil {
			return err
		}
		if current != revision {
			return ErrS3DestinationConflict
		}
	}
	if _, err = tx.ExecContext(ctx, `UPDATE job_definitions SET enabled=? WHERE id=?`, enabled, id); err != nil {
		return err
	}
	return tx.Commit()
}

// External outcomes share the bounded native outbox but have their own backup
// type. Manual runs and results from edited definitions cannot clear incidents.
func recordExternalCopyOutcome(ctx context.Context, tx *sql.Tx, c ExternalCopy, state domain.JobState) error {
	if !c.Intent.Scheduled || c.DefinitionID == 0 || (state != domain.JobFailed && state != domain.JobSucceeded) {
		return nil
	}
	def, err := scanJobDef(tx.QueryRowContext(ctx, `SELECT `+jobDefCols+` FROM job_definitions WHERE id=?`, c.DefinitionID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if JobDefinitionVersion(def) != c.Intent.DefinitionVersion {
		return nil
	}
	if state == domain.JobSucceeded && (c.Phase != "verified" || c.TransferReceipt == "") {
		return errors.New("copy success requires verification receipt")
	}
	at := time.Now().UTC()
	stamp := at.Format(time.RFC3339)
	if _, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO backup_alert_state(device_id,definition_id,last_success) VALUES(?,?,'')`, c.DeviceID, c.DefinitionID); err != nil {
		return err
	}
	var wasFailed bool
	var success string
	if err = tx.QueryRowContext(ctx, `SELECT failed,last_success FROM backup_alert_state WHERE device_id=? AND definition_id=?`, c.DeviceID, c.DefinitionID).Scan(&wasFailed, &success); err != nil {
		return err
	}
	failed := state == domain.JobFailed
	if !failed {
		success = stamp
	}
	if _, err = tx.ExecContext(ctx, `UPDATE backup_alert_state SET failed=?,last_success=? WHERE device_id=? AND definition_id=?`, failed, success, c.DeviceID, c.DefinitionID); err != nil {
		return err
	}
	if failed == wasFailed {
		return nil
	}
	typ, reason := "backup_failed", "Scheduled external copy failed. Inspect the referenced copy run; retained local state may require reconciliation."
	if !failed {
		typ = "backup_recovered"
		reason = "Scheduled external copy passed exact-version ciphertext and COMPLIANCE checks after a recorded incident. Decryption and router recovery are separate checks."
	}
	last, _ := time.Parse(time.RFC3339, success)
	return insertBackupAlert(ctx, tx, BackupAlert{DeviceID: c.DeviceID, DefinitionID: c.DefinitionID, RunID: c.RunID, Type: typ, BackupType: "external_copy", Device: c.Intent.Device.Name, At: at, LastSuccess: last, Reason: reason})
}
