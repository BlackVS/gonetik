package jobs

import (
	"context"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/configaudit"
	"github.com/BlackVS/gonetik/internal/domain"
)

func TestConfigAuditRecoveryNamesSelectedExportMode(t *testing.T) {
	ctx := context.Background()
	fs := &fakeSession{export: exportV1, version: "7.24.2"}
	e, st := testEngine(t, &fakeDialer{session: fs}, nil)
	id, err := st.CreateDevice(ctx, domain.Device{Name: "fixture", Address: "unused"})
	if err != nil {
		t.Fatal(err)
	}
	dev, err := st.GetDevice(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	backup := func(sensitive bool) BackupResult {
		t.Helper()
		r, err := e.BackupDevice(ctx, dev, sensitive, domain.ReasonManual, 0)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	backup(false)
	fs.version = ""
	backup(true)
	fs.version = "7.24.2"
	if r := backup(false); r.SnapshotID != 0 {
		t.Fatal("valid plain capture should deduplicate")
	}
	for _, category := range []configaudit.Category{configaudit.CatSecurity, configaudit.CatLegacy} {
		report, err := e.AuditDeviceConfig(ctx, id, category)
		if err != nil || report.OSVersion != "7.24.2" {
			t.Fatalf("fresh unchanged plain capture was not selected: %+v %v", report, err)
		}
	}

	fresh := backup(true)
	report, err := e.AuditDeviceConfig(ctx, id)
	if err != nil || len(report.Incomplete) != 0 || report.SnapshotID != fresh.SnapshotID || report.OSVersion != "7.24.2" {
		t.Fatalf("following guidance did not recover: %+v %v", report, err)
	}
	// The other mode must be named when it is the latest incomplete capture.
	fs.export = exportV2
	fs.version = "unknown"
	backup(false)
	report, err = e.AuditDeviceConfig(ctx, id, configaudit.CatSecurity)
	if err != nil || !strings.Contains(strings.Join(report.Incomplete, " "), "Refresh inventory") {
		t.Fatalf("plain guidance: %+v %v", report, err)
	}
}
