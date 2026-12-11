package jobs

import (
	"context"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
)

func TestProtectedConfigCaptureKeepsIndependentUnchangedCopy(t *testing.T) {
	fs := &fakeSession{export: exportV1, version: "7.23.1"}
	cap := &captureNotify{}
	e, st := testEngine(t, &fakeDialer{session: fs}, cap)
	ctx := context.Background()
	id, err := st.CreateDevice(ctx, domain.Device{Name: "fixture", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	dev, err := st.GetDevice(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.BackupDevice(ctx, dev, false, domain.ReasonManual, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = configBackupTask(ctx, e, domain.JobRun{DeviceID: id, ProtectBackup: true}); err != nil {
		t.Fatal(err)
	}
	rows, err := st.ListSnapshots(ctx, id, 10)
	if err != nil || len(rows) != 2 || !rows[0].Protected || rows[0].Changed || rows[0].Reason != domain.ReasonManual {
		t.Fatalf("protected capture: %+v %v", rows, err)
	}
	baseline, _, err := st.LatestSnapshotMetaForMode(ctx, id, false)
	if err != nil || baseline != rows[0].ID {
		t.Fatalf("baseline %d %v", baseline, err)
	}
	ordinary, err := e.BackupDevice(ctx, dev, false, domain.ReasonScheduled, 0)
	if err != nil || ordinary.SnapshotID == 0 || ordinary.Changed || len(cap.events) != 0 {
		t.Fatalf("ordinary: %+v %v events=%v", ordinary, err, cap.events)
	}
	ordinary, err = e.BackupDevice(ctx, dev, false, domain.ReasonScheduled, 0)
	if err != nil || ordinary.SnapshotID != 0 || len(cap.events) != 0 {
		t.Fatalf("repeat: %+v %v", ordinary, err)
	}
	fs.export = exportV2
	if _, err = configBackupTask(ctx, e, domain.JobRun{DeviceID: id, ProtectBackup: true}); err != nil {
		t.Fatal(err)
	}
	if len(cap.events) != 1 {
		t.Fatal("missing change notification")
	}
	if _, err = e.BackupDevice(ctx, dev, false, domain.ReasonScheduled, 0); err != nil || len(cap.events) != 1 {
		t.Fatalf("duplicate change notification: %v %v", cap.events, err)
	}
}
