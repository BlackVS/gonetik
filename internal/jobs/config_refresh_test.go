package jobs

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

func TestAutomaticConfigCheckFollowsExactCaptureAndPreservesHistory(t *testing.T) {
	ctx := context.Background()
	fs := &fakeSession{export: exportV1, version: "7.24.2"}
	dialer := &fakeDialer{session: fs}
	e, s := testEngine(t, dialer, nil)
	id, err := s.CreateDevice(ctx, domain.Device{Name: "router", Address: "unused"})
	if err != nil {
		t.Fatal(err)
	}
	dev, _ := s.GetDevice(ctx, id)
	capture := func(mode bool) BackupResult {
		t.Helper()
		r, err := e.BackupDevice(ctx, dev, mode, domain.ReasonManual, 0)
		if err != nil || r.ConfigCheckError != "" {
			t.Fatalf("capture %+v %v", r, err)
		}
		return r
	}
	first := capture(false)
	check, _ := s.ConfigCheck(ctx, id)
	if check == nil || !check.Complete {
		t.Fatal("successful collection did not assess")
	}
	initial := check.CheckedAt
	capture(true)
	unchanged := capture(false)
	if unchanged.SnapshotID != 0 {
		t.Fatal("unchanged capture lost deduplication")
	}
	check, _ = s.ConfigCheck(ctx, id)
	var rep ConfigAuditReport
	if err := json.Unmarshal(check.Report, &rep); err != nil {
		t.Fatal(err)
	}
	// Several captures may share a Windows clock tick; the exact snapshot ID proves the last assessment replaced the intervening sensitive one.
	if rep.SnapshotID != first.SnapshotID || check.CheckedAt.Before(initial) {
		t.Fatalf("wrong capture checked: %+v", rep)
	}
	// An upgrade makes the report historical; checking cannot erase it or reuse
	// the old firmware's configuration as current evidence.
	before := string(check.Report)
	if err := s.UpdateDeviceFacts(ctx, id, domain.Device{OSVersion: "7.25.2"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.RecordConfigCheck(ctx, id); err == nil {
		t.Fatal("old firmware accepted")
	}
	check, _ = s.ConfigCheck(ctx, id)
	if string(check.Report) != before {
		t.Fatal("blocked check erased history")
	}
	counts, _ := s.ConfigCheckCounts(ctx, time.Now())
	if counts["unavailable"] != 1 {
		t.Fatal(counts)
	}
	fs.version = "7.25.2"
	upgraded := capture(false)
	if upgraded.SnapshotID == 0 {
		t.Fatal("new firmware provenance was deduplicated away")
	}
	check, _ = s.ConfigCheck(ctx, id)
	before = string(check.Report)
	dialer.fails = true
	if _, err := e.BackupDevice(ctx, dev, false, domain.ReasonManual, 0); err == nil {
		t.Fatal("failed dial succeeded")
	}
	check, _ = s.ConfigCheck(ctx, id)
	if string(check.Report) != before {
		t.Fatal("failed capture erased history")
	}
	counts, _ = s.ConfigCheckCounts(ctx, time.Now())
	if counts["unavailable"] != 1 {
		t.Fatal(counts)
	}
}

func TestPostUpdateConfigResumeCannotRepeatFirmwareWrites(t *testing.T) {
	for _, failed := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "capture failure"}[failed], func(t *testing.T) {
			ctx := context.Background()
			fs := &fakeSession{export: exportV1, version: "7.25.2"}
			e, s := testEngine(t, &fakeDialer{session: fs, fails: failed}, nil)
			id, _ := s.CreateDevice(ctx, domain.Device{Name: "router", Address: "unused"})
			cid, err := s.CreateCampaign(ctx, domain.UpdateCampaign{Name: "resumed", TargetVersion: "7.25.2", CheckConfigAfterUpdate: true, State: domain.CampaignPaused})
			if err != nil {
				t.Fatal(err)
			}
			if err = s.AddCampaignDevice(ctx, domain.CampaignDevice{CampaignID: cid, DeviceID: id, State: domain.CDOK, ToVersion: "7.25.2"}); err != nil {
				t.Fatal(err)
			}
			if err = s.SetCampaignConfigRefresh(ctx, cid, id, "collecting", ""); err != nil {
				t.Fatal(err)
			}
			camp, _ := s.GetCampaign(ctx, cid)
			rows, _ := s.CampaignDevices(ctx, cid)
			// The fake has no Updater at all: any repeated installation would fail.
			if err = e.upgradeCampaignDeviceClaimed(ctx, camp, rows[0], nil); err != nil {
				t.Fatal(err)
			}
			rows, _ = s.CampaignDevices(ctx, cid)
			want := "succeeded"
			if failed {
				want = "failed"
			}
			if rows[0].State != domain.CDOK || rows[0].ConfigRefreshState != want {
				t.Fatalf("firmware result changed: %+v", rows)
			}
			check, _ := s.ConfigCheck(ctx, id)
			if !failed && check == nil {
				t.Fatal("missing post-update assessment")
			}
		})
	}
}

func TestIncompleteCollectedConfigRetainsLastReport(t *testing.T) {
	ctx := context.Background()
	fs := &fakeSession{export: exportV1, version: "7.24.2"}
	e, s := testEngine(t, &fakeDialer{session: fs}, nil)
	id, err := s.CreateDevice(ctx, domain.Device{Name: "router", Address: "unused"})
	if err != nil {
		t.Fatal(err)
	}
	dev, _ := s.GetDevice(ctx, id)
	if _, err = e.BackupDevice(ctx, dev, false, domain.ReasonManual, 0); err != nil {
		t.Fatal(err)
	}
	previous, _ := s.ConfigCheck(ctx, id)
	if previous == nil || !previous.Complete {
		t.Fatal("missing complete baseline")
	}
	fs.export = exportV1 + "\n/interface ethernet switch vlan\nadd ports=ether1 vlan-id=20\n"
	for i := 0; i < 2; i++ {
		result, err := e.BackupDevice(ctx, dev, false, domain.ReasonManual, 0)
		if err != nil || result.ConfigCheckError == "" {
			t.Fatalf("stored capture must report incomplete check: %+v %v", result, err)
		}
		current, _ := s.ConfigCheck(ctx, id)
		if string(current.Report) != string(previous.Report) {
			t.Fatal("incomplete assessment replaced historical findings")
		}
		counts, err := s.ConfigCheckCounts(ctx, time.Now())
		if err != nil || counts["unavailable"] != 1 {
			t.Fatalf("partial capture presented current: %v %v", counts, err)
		}
	}
}
