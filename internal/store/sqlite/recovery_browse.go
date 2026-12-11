package sqlite

import (
	"context"
	"github.com/BlackVS/gonetik/internal/domain"
)

// RecoverySummary avoids loading every collection's full catalog on a list page.
type RecoverySummary struct {
	ID, CreatedAt, FirstDeviceName string
	Protected                      bool
	Devices, Artifacts             int
}

func (s *Store) RecoveryPage(ctx context.Context, limit, offset int) ([]RecoverySummary, int, error) {
	if limit < 1 || limit > 100 || offset < 0 {
		return nil, 0, ErrRecoveryStorage
	}
	return pageList(ctx, s, `SELECT count(*) FROM recovery_operations WHERE state='committed'`,
		`SELECT o.id,o.created_at,coalesce((SELECT json_extract(d.metadata,'$.Name') FROM recovery_devices d WHERE d.operation_id=o.id ORDER BY d.id LIMIT 1),''),o.protected,
		(SELECT count(*) FROM recovery_devices d WHERE d.operation_id=o.id),
		(SELECT count(*) FROM recovery_artifacts a WHERE a.operation_id=o.id)
		FROM recovery_operations o WHERE o.state='committed' ORDER BY o.created_at DESC,o.id LIMIT ? OFFSET ?`,
		func(row interface{ Scan(...any) error }) (r RecoverySummary, err error) {
			err = row.Scan(&r.ID, &r.CreatedAt, &r.FirstDeviceName, &r.Protected, &r.Devices, &r.Artifacts)
			return
		}, limit, offset)
}

// RecoveryTargets returns a bounded, literal substring search over live devices.
func (s *Store) RecoveryTargets(ctx context.Context, search string, limit, offset int) ([]domain.Device, int, error) {
	if !recoveryText(search, 256) || limit < 1 || limit > 100 || offset < 0 {
		return nil, 0, ErrRecoveryStorage
	}
	const where = ` WHERE instr(lower(name),lower(?))>0 OR instr(lower(address),lower(?))>0`
	return pageList(ctx, s, `SELECT count(*) FROM devices`+where,
		`SELECT `+deviceCols+` FROM devices`+where+` ORDER BY name,id LIMIT ? OFFSET ?`, scanDevice, limit, offset, search, search)
}
