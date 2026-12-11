package jobs

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/configaudit"
	"github.com/BlackVS/gonetik/internal/domain"
)

func TestUnchangedBackupVersionEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, old, fresh string
		capture          bool
	}{
		{"missing", "", "7.24.2", true},
		{"invalid", "unknown", "7.24.2", true},
		{"changed", "7.23.4", "7.24.2", true},
		{"same", "7.24.2", "7.24.2", false},
		{"equivalent", "7.24", "7.24.0 (stable)", false},
		{"missing-fresh", "", "", false},
		{"invalid-fresh", "7.24.2", "unknown", false},
	} {
		for _, sensitive := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/sensitive=%t", tc.name, sensitive), func(t *testing.T) {
				ctx := context.Background()
				fs := &fakeSession{export: exportV1, version: tc.old}
				cap := &captureNotify{}
				e, st := testEngine(t, &fakeDialer{session: fs}, cap)
				id, err := st.CreateDevice(ctx, domain.Device{Name: "fixture", Address: "x"})
				if err != nil {
					t.Fatal(err)
				}
				dev, err := st.GetDevice(ctx, id)
				if err != nil {
					t.Fatal(err)
				}
				first, err := e.BackupDevice(ctx, dev, sensitive, domain.ReasonManual, 0)
				if err != nil {
					t.Fatal(err)
				}
				before, err := st.GetSnapshotMeta(ctx, first.SnapshotID)
				if err != nil {
					t.Fatal(err)
				}
				raw, canon, err := st.SnapshotBlobs(ctx, first.SnapshotID)
				if err != nil {
					t.Fatal(err)
				}
				oldAudit, err := e.AuditDeviceConfig(ctx, id, configaudit.CatSecurity)
				if err != nil {
					t.Fatal(err)
				}
				if tc.name == "missing" || tc.name == "invalid" {
					if len(oldAudit.Incomplete) == 0 {
						t.Fatal("missing version did not require a fresh backup")
					}
				}
				fs.version = tc.fresh
				res, err := e.BackupDevice(ctx, dev, sensitive, domain.ReasonScheduled, 0)
				if err != nil {
					t.Fatal(err)
				}
				if (res.SnapshotID != 0) != tc.capture || res.First || res.Changed || res.Diff != "" {
					t.Fatalf("new evidence: %+v", res)
				}
				after, err := st.GetSnapshotMeta(ctx, first.SnapshotID)
				if err != nil {
					t.Fatal(err)
				}
				if before.OSVersion != after.OSVersion || !before.TakenAt.Equal(after.TakenAt) || before.SHA256 != after.SHA256 {
					t.Fatal("historical capture evidence was changed")
				}
				rawAfter, canonAfter, err := st.SnapshotBlobs(ctx, first.SnapshotID)
				if err != nil || !bytes.Equal(raw, rawAfter) || !bytes.Equal(canon, canonAfter) {
					t.Fatal("historical blobs changed", err)
				}
				if tc.capture {
					if !before.CheckedAt.Equal(after.CheckedAt) {
						t.Fatal("old capture claimed the new version check")
					}
					latest, err := st.GetSnapshotMeta(ctx, res.SnapshotID)
					if err != nil {
						t.Fatal(err)
					}
					if latest.OSVersion != tc.fresh || latest.Sensitive != sensitive || latest.Changed || latest.SHA256 != before.SHA256 {
						t.Fatalf("fresh capture: %+v", latest)
					}
					audit, err := e.AuditDeviceConfig(ctx, id, configaudit.CatSecurity)
					if err != nil || len(audit.Incomplete) != 0 || audit.SnapshotID != res.SnapshotID || audit.OSVersion != tc.fresh {
						t.Fatalf("fresh backup did not repair audit evidence: %+v %v", audit, err)
					}
					if !strings.Contains(res.Summary(), "configuration unchanged, snapshot") {
						t.Fatal(res.Summary())
					}
				}
				repeat, err := e.BackupDevice(ctx, dev, sensitive, domain.ReasonScheduled, 0)
				if err != nil || repeat.SnapshotID != 0 || repeat.Changed {
					t.Fatalf("repeat: %+v %v", repeat, err)
				}
				if len(cap.events) != 0 {
					t.Fatal("unchanged export emitted a config change notification")
				}
			})
		}
	}
}
