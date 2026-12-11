package sqlite

import (
	"context"
	"reflect"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/retention"
)

func TestBackupReferenceIssues(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	owner, err := s.CreateDevice(ctx, domain.Device{Name: "owner", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.CreateDevice(ctx, domain.Device{Name: "other", Address: "y"})
	if err != nil {
		t.Fatal(err)
	}
	textID, err := s.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: owner, SHA256: "fixture"}, []byte{1}, []byte{2})
	if err != nil {
		t.Fatal(err)
	}
	binaryID, err := s.InsertBinaryBackup(ctx, domain.BinaryBackup{DeviceID: owner, BlobID: "fixture"}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	newPlan := func() int64 {
		t.Helper()
		id, err := s.CreateChangePlan(ctx, domain.ChangePlan{Title: "fixture", Script: "x"}, []int64{owner, other})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	valid, missing, wrong := newPlan(), newPlan(), newPlan()
	set := func(plan, device, text, binary int64) {
		t.Helper()
		if err := s.SetChangePlanDeviceResult(ctx, plan, device, domain.ChangeDevApplied, text, binary, "", ""); err != nil {
			t.Fatal(err)
		}
	}
	set(valid, owner, textID, binaryID)
	// Legacy zero values and untouched NULL references both mean absent.
	if _, err := s.db.Exec(`UPDATE change_plan_devices SET pre_snapshot_id = 0, pre_binary_backup_id = 0 WHERE plan_id = ? AND device_id = ?`, valid, other); err != nil {
		t.Fatal(err)
	}
	set(missing, owner, 90001, 90002)
	set(wrong, other, textID, binaryID)
	want := []BackupReferenceIssue{
		{missing, owner, retention.Kind("binary"), 90002, 0, "missing"},
		{missing, owner, retention.Kind("text"), 90001, 0, "missing"},
		{wrong, other, retention.Kind("binary"), binaryID, owner, "wrong_device"},
		{wrong, other, retention.Kind("text"), textID, owner, "wrong_device"},
	}
	for i := 0; i < 2; i++ {
		got, err := s.ListBackupReferenceIssues(ctx)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("issues=%+v, want %+v, error=%v", got, want, err)
		}
		if decisions, err := s.PreviewRetention(ctx, retention.Policy{KeepLast: 1, Timezone: "UTC"}); err == nil || decisions != nil {
			t.Fatalf("invalid preview: %v, %v", decisions, err)
		}
	}
	// A diagnostic read must leave both kinds of invalid reference intact.
	var snapshotRef, binaryRef int64
	if err := s.db.QueryRow(`SELECT pre_snapshot_id, pre_binary_backup_id FROM change_plan_devices WHERE plan_id = ? AND device_id = ?`, missing, owner).Scan(&snapshotRef, &binaryRef); err != nil {
		t.Fatal(err)
	}
	if snapshotRef != 90001 || binaryRef != 90002 {
		t.Fatal("diagnostics changed references")
	}
	set(missing, owner, 0, 0)
	set(wrong, other, 0, 0)
	if got, err := s.ListBackupReferenceIssues(ctx); err != nil || len(got) != 0 {
		t.Fatalf("fresh diagnostics: %v, %v", got, err)
	}
	if got, err := s.PreviewRetention(ctx, retention.Policy{KeepLast: 1, Timezone: "UTC"}); err != nil || len(got) != 2 {
		t.Fatalf("repaired fixture preview: %v, %v", got, err)
	}
}
