package sqlite

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

func TestSecurityCountsMatchFilteredPages(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	at := time.Now().UTC()
	for _, row := range []struct {
		name              string
		affected, unknown int
		checked           bool
		age               time.Duration
	}{
		{"affected", 2, 0, true, 0}, {"uncertain", 0, 3, true, 0}, {"old", 0, 0, true, -25 * time.Hour}, {"new", 0, 0, false, 0}, {"clean", 0, 0, true, 0},
	} {
		id, err := s.CreateDevice(ctx, domain.Device{Name: row.name, Address: row.name})
		if err != nil {
			t.Fatal(err)
		}
		if err = s.UpdateDeviceFacts(ctx, id, domain.Device{OSVersion: "7.20"}); err != nil {
			t.Fatal(err)
		}
		if row.checked {
			if err = s.SaveSecurityCheck(ctx, id, "7.20", at.Add(row.age), row.affected, row.unknown, row.unknown, 0, 0, true, []byte(`{}`)); err != nil {
				t.Fatal(err)
			}
		}
	}
	counts, err := s.SecurityCounts(ctx, at)
	if err != nil {
		t.Fatal(err)
	}
	if counts.Affected != 1 || counts.NeedsAssessment != 3 {
		t.Fatalf("counts %+v", counts)
	}
	for _, filter := range []string{"affected", "assessment"} {
		rows, total, err := s.SecurityDevicesPage(ctx, filter, at, 1, 0)
		if err != nil {
			t.Fatal(err)
		}
		want := counts.Affected
		if filter == "assessment" {
			want = counts.NeedsAssessment
		}
		if total != want || len(rows) != 1 {
			t.Fatalf("%s page %d/%d want %d", filter, len(rows), total, want)
		}
	}
	dev, err := s.DeviceByName(ctx, "clean")
	if err != nil {
		t.Fatal(err)
	}
	if err = s.UpdateDeviceFacts(ctx, dev.ID, domain.Device{OSVersion: "7.21"}); err != nil {
		t.Fatal(err)
	}
	counts, err = s.SecurityCounts(ctx, at)
	if err != nil || counts.NeedsAssessment != 4 {
		t.Fatalf("version change not invalidated: %+v %v", counts, err)
	}
}

func TestSecurityTriageCategoriesAndLegacyCheck(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	at := time.Now().UTC()
	for _, name := range []string{"unsupported", "unavailable", "conflict", "legacy"} {
		id, err := s.CreateDevice(ctx, domain.Device{Name: name, Address: name})
		if err != nil {
			t.Fatal(err)
		}
		if err = s.UpdateDeviceFacts(ctx, id, domain.Device{OSVersion: "7.20"}); err != nil {
			t.Fatal(err)
		}
		conflict, declined, unavailable := 0, 0, 0
		switch name {
		case "unsupported":
			declined = 1
		case "unavailable":
			unavailable = 1
		case "conflict":
			conflict = 1
		}
		if err = s.SaveSecurityCheck(ctx, id, "7.20", at, 0, 1, conflict, declined, unavailable, true, []byte(`{}`)); err != nil {
			t.Fatal(err)
		}
		if name == "legacy" {
			// Assessments from the previous matching policy must request recheck.
			if _, err = s.db.ExecContext(ctx, `UPDATE security_device_checks SET triage_version=1, conflicts=1, declined=1, unavailable=1 WHERE device_id=?`, id); err != nil {
				t.Fatal(err)
			}
		}
	}
	counts, err := s.SecurityCounts(ctx, at)
	if err != nil || counts.NeedsRecheck != 1 || counts.NeedsAssessment != 4 || counts.Conflicts != 1 || counts.Declined != 1 || counts.Unavailable != 1 {
		t.Fatalf("categories %+v %v", counts, err)
	}
	for filter, name := range map[string]string{"recheck": "legacy", "conflicts": "conflict", "unsupported": "unsupported", "unavailable": "unavailable"} {
		rows, total, err := s.SecurityDevicesPage(ctx, filter, at, 25, 0)
		if err != nil || total != 1 || len(rows) != 1 || rows[0].Name != name {
			t.Fatalf("%s: %+v %d %v", filter, rows, total, err)
		}
	}
}
