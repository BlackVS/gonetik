package sqlite

import (
	"context"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

// pageList runs a COUNT plus a LIMIT/OFFSET-windowed SELECT sharing the same
// WHERE args, backing the API's limit+offset+X-Total-Count pagination. The
// unpaged List* methods stay for internal callers that want everything.
func pageList[T any](ctx context.Context, s *Store, countQ, listQ string,
	scan func(interface{ Scan(...any) error }) (T, error), limit, offset int, args ...any) ([]T, int, error) {
	var total int
	if err := s.db.QueryRowContext(ctx, countQ, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, listQ, append(append([]any{}, args...), limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []T
	for rows.Next() {
		v, err := scan(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, v)
	}
	return out, total, rows.Err()
}

// ListDevicesPage returns one page of devices (ordered by name) plus the
// total device count.
func (s *Store) ListDevicesPage(ctx context.Context, limit, offset int) ([]domain.Device, int, error) {
	return pageList(ctx, s, `SELECT COUNT(*) FROM devices`,
		`SELECT `+deviceCols+` FROM devices ORDER BY name LIMIT ? OFFSET ?`,
		scanDevice, limit, offset)
}

// deviceSortCols whitelists sort keys for ListDevicesPageSorted; the raw
// parameter never reaches SQL text.
var deviceSortCols = map[string]string{
	"name":      "name",
	"status":    "status",
	"version":   "os_version",
	"last_seen": "last_seen_at",
}

// ListDevicesPageSorted returns one page of devices ordered by a whitelisted
// column (unknown keys fall back to name) plus the total device count.
func (s *Store) ListDevicesPageSorted(ctx context.Context, sort string, desc bool, limit, offset int) ([]domain.Device, int, error) {
	return s.ListDevicesPageFiltered(ctx, sort, desc, limit, offset, "")
}

// ListDevicesPageFiltered applies a dashboard filter before counting and paging.
func (s *Store) ListDevicesPageFiltered(ctx context.Context, sort string, desc bool, limit, offset int, filter string) ([]domain.Device, int, error) {
	where := ""
	switch filter {
	case "up":
		where = " WHERE status = 'up'"
	case "unreachable":
		where = " WHERE status = 'unreachable'"
	case "updates":
		where = " WHERE " + deviceUpdateEligible
	}
	col, ok := deviceSortCols[sort]
	if !ok {
		col = "name"
	}
	dir := "ASC"
	if desc {
		dir = "DESC"
	}
	return pageList(ctx, s, `SELECT COUNT(*) FROM devices`+where,
		`SELECT `+deviceCols+` FROM devices`+where+` ORDER BY `+col+` `+dir+`, name LIMIT ? OFFSET ?`,
		scanDevice, limit, offset)
}

// ListSnapshotsPage returns one page of a device's snapshots (newest first)
// plus its total snapshot count.
func (s *Store) ListSnapshotsPage(ctx context.Context, deviceID int64, limit, offset int) ([]domain.ConfigSnapshot, int, error) {
	return pageList(ctx, s, `SELECT COUNT(*) FROM config_snapshots WHERE device_id = ?`,
		`SELECT `+snapMetaCols+` FROM config_snapshots WHERE device_id = ?
		 ORDER BY taken_at DESC, id DESC LIMIT ? OFFSET ?`,
		scanSnapMeta, limit, offset, deviceID)
}

// ListBinaryBackupsPage returns one page of a device's binary backups
// (newest first) plus its total count.
func (s *Store) ListBinaryBackupsPage(ctx context.Context, deviceID int64, limit, offset int) ([]domain.BinaryBackup, int, error) {
	return pageList(ctx, s, `SELECT COUNT(*) FROM binary_backups WHERE device_id = ?`,
		`SELECT `+binCols+` FROM binary_backups WHERE device_id = ?
		 ORDER BY taken_at DESC, id DESC LIMIT ? OFFSET ?`,
		scanBin, limit, offset, deviceID)
}

// ListRunsPage returns one page of job runs (newest first) plus the total.
func (s *Store) ListRunsPage(ctx context.Context, limit, offset int) ([]domain.JobRun, int, error) {
	return pageList(ctx, s, `SELECT COUNT(*) FROM job_runs`,
		`SELECT `+runCols+` FROM job_runs ORDER BY id DESC LIMIT ? OFFSET ?`,
		scanRun, limit, offset)
}

func (s *Store) ListFailedRunsPage(ctx context.Context, limit, offset int, since time.Time) ([]domain.JobRun, int, error) {
	return pageList(ctx, s, `SELECT COUNT(*) FROM job_runs WHERE state='failed' AND finished_at>=?`,
		`SELECT `+runCols+` FROM job_runs WHERE state='failed' AND finished_at>=? ORDER BY id DESC LIMIT ? OFFSET ?`,
		scanRun, limit, offset, since.UTC().Format(time.RFC3339))
}

// RunPage locates a run in the newest-first history, including old failures
// linked from coverage. A deleted or unknown run returns sql.ErrNoRows.
func (s *Store) RunPage(ctx context.Context, id int64, pageSize int) (int, error) {
	if pageSize < 1 {
		pageSize = 30
	}
	var page int
	err := s.db.QueryRowContext(ctx, `SELECT 1 + (SELECT COUNT(*) FROM job_runs WHERE id > r.id) / ?
		FROM job_runs r WHERE r.id = ?`, pageSize, id).Scan(&page)
	return page, err
}

// ListCampaignsPage returns one page of campaigns (newest first) plus the total.
func (s *Store) ListCampaignsPage(ctx context.Context, limit, offset int) ([]domain.UpdateCampaign, int, error) {
	return pageList(ctx, s, `SELECT COUNT(*) FROM update_campaigns`,
		`SELECT `+campCols+` FROM update_campaigns ORDER BY id DESC LIMIT ? OFFSET ?`,
		scanCampaign, limit, offset)
}

// ListChangePlansPage returns one page of change plans (newest first) plus
// the total.
func (s *Store) ListChangePlansPage(ctx context.Context, limit, offset int) ([]domain.ChangePlan, int, error) {
	return pageList(ctx, s, `SELECT COUNT(*) FROM change_plans`,
		`SELECT `+planCols+` FROM change_plans ORDER BY id DESC LIMIT ? OFFSET ?`,
		scanPlan, limit, offset)
}

// ListAuditPage returns one page of audit entries matching the filter plus
// the total match count. f.Limit is ignored; the page window comes from
// limit/offset.
func (s *Store) ListAuditPage(ctx context.Context, f AuditFilter, limit, offset int) ([]domain.AuditEntry, int, error) {
	where, args := auditWhere(f)
	return pageList(ctx, s, `SELECT COUNT(*) FROM audit_log`+where,
		`SELECT id, at, actor, action, COALESCE(device_id, 0), detail, mutating FROM audit_log`+where+
			` ORDER BY at DESC, id DESC LIMIT ? OFFSET ?`,
		scanAudit, limit, offset, args...)
}
