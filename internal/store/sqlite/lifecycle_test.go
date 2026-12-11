package sqlite

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

// TestDeleteDeviceCascades verifies DeleteDevice leaves no orphan rows in any
// table that references the device — including device_locks, which has no
// ON DELETE CASCADE and must be cleared explicitly.
func TestDeleteDeviceCascades(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()

	devID, err := s.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	// Populate every device-referencing table.
	if _, err := s.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: devID, SHA256: "h", Reason: domain.ReasonManual},
		[]byte("raw"), []byte("canon")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.InsertBinaryBackup(ctx, domain.BinaryBackup{
		DeviceID: devID, OSVersion: "7", BlobID: "blob1", SHA256: "h", SizeBytes: 1, Reason: "manual",
	}, "ref", nil); err != nil {
		t.Fatal(err)
	}
	if err := s.PinHostKey(ctx, devID, "ssh-ed25519", "AAAA", "SHA256:x"); err != nil {
		t.Fatal(err)
	}
	gid, err := s.CreateGroup(ctx, "g", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddGroupMember(ctx, gid, devID); err != nil {
		t.Fatal(err)
	}
	profID, err := s.UpsertWGProfile(ctx, devID, "wg0", 51820, "PUB", "10.0.0.1/24", "vpn:51820")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.InsertWGPeer(ctx, domain.WGPeer{ProfileID: profID, Name: "alice", PublicKey: "P",
		AllowedIPs: "10.0.0.2/32", ClientAddress: "10.0.0.2/32"}, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.EnqueueRun(ctx, domain.JobFacts, devID, 0); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.AcquireDeviceLock(ctx, devID, "me", time.Minute); err != nil || !ok {
		t.Fatalf("lock: ok=%v err=%v", ok, err)
	}

	blobs, err := s.DeviceBlobIDs(ctx, devID)
	if err != nil || len(blobs) != 1 || blobs[0] != "blob1" {
		t.Fatalf("blob ids: %v err=%v", blobs, err)
	}
	snaps, backups, bytes, err := s.DeviceUsage(ctx, devID)
	if err != nil || snaps != 1 || backups != 1 || bytes != 1 {
		t.Fatalf("usage: %d %d %d err=%v", snaps, backups, bytes, err)
	}

	if err := s.DeleteDevice(ctx, devID); err != nil {
		t.Fatal(err)
	}

	for _, q := range []struct {
		name, sql string
	}{
		{"devices", `SELECT COUNT(*) FROM devices`},
		{"config_snapshots", `SELECT COUNT(*) FROM config_snapshots`},
		{"binary_backups", `SELECT COUNT(*) FROM binary_backups`},
		{"known_hosts", `SELECT COUNT(*) FROM known_hosts`},
		{"device_group_members", `SELECT COUNT(*) FROM device_group_members`},
		{"wg_profiles", `SELECT COUNT(*) FROM wg_profiles`},
		{"wg_peers", `SELECT COUNT(*) FROM wg_peers`},
		{"job_runs", `SELECT COUNT(*) FROM job_runs`},
		{"device_locks", `SELECT COUNT(*) FROM device_locks`},
	} {
		var n int
		if err := s.db.QueryRowContext(ctx, q.sql).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Errorf("%s: %d orphan row(s) after DeleteDevice", q.name, n)
		}
	}
	// The group itself survives (only the membership went away).
	groups, err := s.ListExplicitGroups(ctx)
	if err != nil || len(groups) != 1 || groups[0].Members != 0 {
		t.Fatalf("groups after delete: %+v err=%v", groups, err)
	}
}

// TestPruneBinaryBackups exercises both protection rules: the newest
// keepLast per device survive regardless of age, and a backup referenced by
// a change plan's pre_binary_backup_id is never pruned (rollback material).
func TestPruneBinaryBackups(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	devID, _ := s.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})

	backdate := func(id int64, days int) {
		t.Helper()
		at := time.Now().AddDate(0, 0, -days).UTC().Format(time.RFC3339)
		if _, err := s.db.ExecContext(ctx,
			`UPDATE binary_backups SET taken_at = ? WHERE id = ?`, at, id); err != nil {
			t.Fatal(err)
		}
	}
	var ids []int64
	for i := 1; i <= 5; i++ {
		id, err := s.InsertBinaryBackup(ctx, domain.BinaryBackup{
			DeviceID: devID, OSVersion: "7", BlobID: fmt.Sprintf("blob%d", i),
			SHA256: "h", SizeBytes: 1, Reason: "manual",
		}, "ref", nil)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	backdate(ids[0], 300) // b1: old
	backdate(ids[1], 290) // b2: old but referenced by a plan
	backdate(ids[2], 280) // b3: old
	backdate(ids[3], 10)  // b4, b5: recent
	backdate(ids[4], 5)

	planID, err := s.CreateChangePlan(ctx, domain.ChangePlan{Title: "p", Script: "x"}, []int64{devID})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetChangePlanDeviceResult(ctx, planID, devID, domain.ChangeDevApplied, 0, ids[1], "", ""); err != nil {
		t.Fatal(err)
	}

	victims, err := s.PruneBinaryBackups(ctx, time.Now().AddDate(0, 0, -180), 1)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, v := range victims {
		got[v.BlobID] = true
	}
	if len(victims) != 2 || !got["blob1"] || !got["blob3"] {
		t.Fatalf("pruned %v, want blob1+blob3 (b2 is plan rollback material)", victims)
	}
	remaining, err := s.ListBinaryBackups(ctx, devID, 0)
	if err != nil || len(remaining) != 3 {
		t.Fatalf("remaining: %+v err=%v", remaining, err)
	}

	// keepLast dominates age: with keepLast=3 everything left survives even
	// with a cutoff in the future.
	victims, err = s.PruneBinaryBackups(ctx, time.Now().AddDate(0, 0, 1), 3)
	if err != nil {
		t.Fatal(err)
	}
	// b2 (referenced) is outside the newest-3? Remaining are b2,b4,b5 — all
	// within keepLast 3, so nothing is pruned.
	if len(victims) != 0 {
		t.Fatalf("keepLast should have protected everything: %v", victims)
	}
}

func TestGroupsCRUD(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()

	id, err := s.CreateGroup(ctx, "canary", true)
	if err != nil {
		t.Fatal(err)
	}
	// Duplicate names are rejected (UNIQUE).
	if _, err := s.CreateGroup(ctx, "canary", false); err == nil {
		t.Fatal("expected duplicate group name to fail")
	}
	devID, _ := s.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	if err := s.AddGroupMember(ctx, id, devID); err != nil {
		t.Fatal(err)
	}
	// Idempotent add.
	if err := s.AddGroupMember(ctx, id, devID); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GroupByName(ctx, "canary"); err != nil || got != id {
		t.Fatalf("GroupByName: %d err=%v", got, err)
	}
	groups, err := s.ListExplicitGroups(ctx)
	if err != nil || len(groups) != 1 || groups[0].Members != 1 || !groups[0].IsCanary {
		t.Fatalf("list: %+v err=%v", groups, err)
	}
	ids, err := s.GroupDeviceIDs(ctx, id)
	if err != nil || !ids[devID] {
		t.Fatalf("members: %v err=%v", ids, err)
	}
	if removed, err := s.RemoveGroupMember(ctx, id, devID); err != nil || !removed {
		t.Fatalf("remove member: removed=%v err=%v", removed, err)
	}
	// Removing a non-member is reported, not an error.
	if removed, err := s.RemoveGroupMember(ctx, id, devID); err != nil || removed {
		t.Fatalf("non-member removal: removed=%v err=%v", removed, err)
	}

	// A group referenced by a campaign as its canary group is still
	// deletable: the campaign reference is detached, not FK-blocked.
	campID, err := s.CreateCampaign(ctx, domain.UpdateCampaign{
		Name: "c", TargetVersion: "7.24", CanaryGroupID: id,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddGroupMember(ctx, id, devID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteGroup(ctx, id); !errors.Is(err, ErrGroupNotEmpty) {
		t.Fatalf("nonempty group deletion: %v", err)
	}
	still, err := s.GetCampaign(ctx, campID)
	if err != nil || still.CanaryGroupID != id {
		t.Fatalf("rejected deletion changed campaign: %+v %v", still, err)
	}
	if members, err := s.GroupDeviceIDs(ctx, id); err != nil || !members[devID] {
		t.Fatalf("rejected deletion changed membership: %v %v", members, err)
	}
	if _, err := s.RemoveGroupMember(ctx, id, devID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteGroup(ctx, id); err != nil {
		t.Fatalf("delete of a campaign-referenced group failed: %v", err)
	}
	if got, _ := s.GroupByName(ctx, "canary"); got != 0 {
		t.Fatalf("group still resolvable after delete: %d", got)
	}
	camp, err := s.GetCampaign(ctx, campID)
	if err != nil || camp.CanaryGroupID != 0 {
		t.Fatalf("campaign canary reference not detached: %+v err=%v", camp, err)
	}
}

// The statement refuses to move an aborted campaign, and that refusal is not an
// error — so a caller that only checks err cannot tell a recorded state from
// one the store silently dropped.
func TestSetCampaignStateReportsWhetherItApplied(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()

	id, err := s.CreateCampaign(ctx, domain.UpdateCampaign{Name: "c", BatchSize: 1})
	if err != nil {
		t.Fatal(err)
	}
	applied, err := s.SetCampaignState(ctx, id, domain.CampaignRolling)
	if err != nil || !applied {
		t.Fatalf("applied=%v err=%v, want a write that landed", applied, err)
	}
	if _, err := s.AbortCampaign(ctx, id); err != nil {
		t.Fatal(err)
	}
	applied, err = s.SetCampaignState(ctx, id, domain.CampaignDone)
	if err != nil {
		t.Fatalf("a refusal is not an error: %v", err)
	}
	if applied {
		t.Error("reported that an aborted campaign was moved to done; the statement excludes " +
			"aborted rows, so a caller would claim a state the row never reached")
	}
	c, err := s.GetCampaign(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if c.State != domain.CampaignAborted {
		t.Errorf("state = %s, want the abort to have stood", c.State)
	}
}
