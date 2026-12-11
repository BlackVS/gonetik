package sqlite

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/BlackVS/gonetik/internal/domain"
)

// EnqueueProtectedBackup keeps an explicit protected capture separate from
// scheduled or ordinary manual work and persists that choice across retries.
func (s *Store) EnqueueProtectedBackup(ctx context.Context, kind domain.JobKind, deviceID int64) (int64, bool, error) {
	if deviceID <= 0 || (kind != domain.JobConfigBackup && kind != domain.JobBinaryBackup) {
		return 0, false, fmt.Errorf("invalid protected backup request")
	}
	result, err := s.db.ExecContext(ctx, `INSERT INTO job_runs(kind,device_id,state,queued_at,protect_backup)
 SELECT ?,?,'queued',?,1 WHERE NOT EXISTS(SELECT 1 FROM job_runs WHERE kind=? AND device_id=? AND state='queued' AND protect_backup=1)`, kind, deviceID, now(), kind, deviceID)
	if err != nil {
		return 0, false, err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return 0, false, err
	}
	if n > 0 {
		id, err := result.LastInsertId()
		return id, true, err
	}
	var id int64
	err = s.db.QueryRowContext(ctx, `SELECT id FROM job_runs WHERE kind=? AND device_id=? AND state='queued' AND protect_backup=1 LIMIT 1`, kind, deviceID).Scan(&id)
	if err == sql.ErrNoRows {
		return 0, false, nil
	}
	return id, false, err
}
