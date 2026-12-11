package sqlite

import (
	"context"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
)

func TestSaveChangePlanPreviewAtomic(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	var ids []int64
	for _, name := range []string{"r1", "r2"} {
		id, err := s.CreateDevice(ctx, domain.Device{Name: name, Address: name})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	id, err := s.CreateChangePlan(ctx, domain.ChangePlan{Title: "atomic preview", Script: "/system identity print"}, ids)
	if err != nil {
		t.Fatal(err)
	}
	// Fail the second device write, irrespective of map iteration order.
	// Neither the first device write nor the plan transition may survive.
	_, err = s.db.ExecContext(ctx, `CREATE TRIGGER fail_second_preview AFTER UPDATE ON change_plan_devices
		WHEN (SELECT count(*) FROM change_plan_devices WHERE plan_id = NEW.plan_id AND state = 'previewed') = 2
		BEGIN SELECT RAISE(ABORT, 'injected preview failure'); END`)
	if err != nil {
		t.Fatal(err)
	}
	previews := map[int64]string{ids[0]: "first preview", ids[1]: "second preview"}
	if saved, err := s.SaveChangePlanPreview(ctx, id, previews); err == nil || saved {
		t.Fatalf("injected failure reported success: saved=%v err=%v", saved, err)
	}
	plan, err := s.GetChangePlan(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if plan.State != domain.ChangeDraft {
		t.Fatalf("failed preview armed plan: %s", plan.State)
	}
	devices, err := s.ChangePlanDevices(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	for _, dev := range devices {
		if dev.State != domain.ChangeDevPending || dev.PreviewDiff != "" {
			t.Fatalf("partial preview survived: %+v", dev)
		}
	}
	if _, err := s.db.ExecContext(ctx, `DROP TRIGGER fail_second_preview`); err != nil {
		t.Fatal(err)
	}
	for round := 0; round < 2; round++ {
		if saved, err := s.SaveChangePlanPreview(ctx, id, previews); err != nil || !saved {
			t.Fatalf("save round %d: %v %v", round, saved, err)
		}
		plan, err := s.GetChangePlan(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if plan.State != domain.ChangePreviewed {
			t.Fatalf("successful preview did not arm draft: %s", plan.State)
		}
		devices, err := s.ChangePlanDevices(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		for _, dev := range devices {
			if dev.State != domain.ChangeDevPreviewed || dev.PreviewDiff != previews[dev.DeviceID] {
				t.Fatalf("preview missing: %+v", dev)
			}
		}
		previews[ids[0]] = "refreshed preview"
	}
}
