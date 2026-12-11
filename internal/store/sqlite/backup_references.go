package sqlite

import (
	"context"

	"github.com/BlackVS/gonetik/internal/retention"
)

type BackupReferenceReason string

const (
	BackupReferenceMissing     BackupReferenceReason = "missing"
	BackupReferenceWrongDevice BackupReferenceReason = "wrong_device"
)

// BackupReferenceIssue identifies an inconsistent recovery reference without
// exposing backup contents. ArtifactDeviceID is zero when the artifact is missing.
type BackupReferenceIssue struct {
	PlanID           int64
	DeviceID         int64
	Kind             retention.Kind
	ArtifactID       int64
	ArtifactDeviceID int64
	Reason           BackupReferenceReason
}

// ListBackupReferenceIssues reads current metadata only. It never repairs or
// clears references. Results are ordered by plan, device and artifact kind;
// they explain preview failures but are not authority for later mutations.
func (s *Store) ListBackupReferenceIssues(ctx context.Context) ([]BackupReferenceIssue, error) {
	rows, err := s.db.QueryContext(ctx, `
	 SELECT c.plan_id, c.device_id, 'text' AS kind, c.pre_snapshot_id,
	 COALESCE(a.device_id, 0), CASE WHEN a.id IS NULL THEN ? ELSE ? END
	 FROM change_plan_devices c LEFT JOIN config_snapshots a ON a.id = c.pre_snapshot_id
	 WHERE c.pre_snapshot_id IS NOT NULL AND c.pre_snapshot_id != 0
	 AND (a.id IS NULL OR a.device_id != c.device_id)
	 UNION ALL
	 SELECT c.plan_id, c.device_id, 'binary' AS kind, c.pre_binary_backup_id,
	 COALESCE(a.device_id, 0), CASE WHEN a.id IS NULL THEN ? ELSE ? END
	 FROM change_plan_devices c LEFT JOIN binary_backups a ON a.id = c.pre_binary_backup_id
	 WHERE c.pre_binary_backup_id IS NOT NULL AND c.pre_binary_backup_id != 0
	 AND (a.id IS NULL OR a.device_id != c.device_id)
	 ORDER BY 1, 2, 3`, BackupReferenceMissing, BackupReferenceWrongDevice, BackupReferenceMissing, BackupReferenceWrongDevice)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var issues []BackupReferenceIssue
	for rows.Next() {
		var issue BackupReferenceIssue
		if err := rows.Scan(&issue.PlanID, &issue.DeviceID, &issue.Kind, &issue.ArtifactID, &issue.ArtifactDeviceID, &issue.Reason); err != nil {
			return nil, err
		}
		issues = append(issues, issue)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return issues, nil
}
