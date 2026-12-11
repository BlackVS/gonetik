package sqlite

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

type SecurityCounts struct {
	Affected        int
	NeedsAssessment int
	NeedsRecheck    int
	Conflicts       int
	Declined        int
	Unavailable     int
}

func securityFilter(filter string, at time.Time) (string, []any, error) {
	switch filter {
	case "":
		return "1=1", nil, nil
	case "affected":
		return `EXISTS (SELECT 1 FROM security_device_checks c WHERE c.device_id=devices.id AND c.affected>0)`, nil, nil
	case "conflicts", "unsupported", "unavailable":
		column := map[string]string{"conflicts": "conflicts", "unsupported": "declined", "unavailable": "unavailable"}[filter]
		return `EXISTS (SELECT 1 FROM security_device_checks c WHERE c.device_id=devices.id AND c.triage_version=` + strconv.Itoa(SecurityTriageVersion) + ` AND c.` + column + `>0)`, nil, nil
	case "recheck", "assessment":
		conditions := ""
		if filter == "assessment" {
			conditions = " AND c.conflicts=0 AND c.declined=0 AND c.unavailable=0"
		}

		return `NOT EXISTS (SELECT 1 FROM security_device_checks c WHERE c.device_id=devices.id AND c.version=devices.os_version AND c.version<>'' AND c.triage_version=` + strconv.Itoa(SecurityTriageVersion) + conditions + ` AND c.sources_healthy=1 AND julianday(c.checked_at)>=julianday(?) AND julianday(c.checked_at)<=julianday(?))`, []any{at.Add(-24 * time.Hour).UTC().Format(time.RFC3339Nano), at.Add(5 * time.Minute).UTC().Format(time.RFC3339Nano)}, nil
	default:
		return "", nil, errors.New("unknown security filter")
	}
}

func (s *Store) SecurityCounts(ctx context.Context, at time.Time) (SecurityCounts, error) {
	var out SecurityCounts
	for _, item := range []struct {
		filter string
		count  *int
	}{{"affected", &out.Affected}, {"assessment", &out.NeedsAssessment}, {"recheck", &out.NeedsRecheck}, {"conflicts", &out.Conflicts}, {"unsupported", &out.Declined}, {"unavailable", &out.Unavailable}} {
		where, args, _ := securityFilter(item.filter, at)
		if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM devices WHERE `+where, args...).Scan(item.count); err != nil {
			return out, err
		}
	}
	return out, nil
}

func (s *Store) SecurityDevicesPage(ctx context.Context, filter string, at time.Time, limit, offset int) ([]domain.Device, int, error) {
	if limit < 1 || limit > 100 || offset < 0 {
		return nil, 0, errors.New("invalid security page")
	}
	where, args, err := securityFilter(filter, at)
	if err != nil {
		return nil, 0, err
	}
	return pageList(ctx, s, `SELECT count(*) FROM devices WHERE `+where,
		`SELECT `+deviceCols+` FROM devices WHERE `+where+` ORDER BY name,id LIMIT ? OFFSET ?`, scanDevice, limit, offset, args...)
}
