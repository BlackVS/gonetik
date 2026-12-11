package jobs

import (
	"context"
	"errors"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"reflect"
	"testing"
)

func TestAutomaticCampaignFreezesTargets(t *testing.T) {
	e, st := campaignTestEngine(t, nil)
	ctx := context.Background()
	a, err := st.CreateDevice(ctx, domain.Device{Name: "a", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := st.CreateDevice(ctx, domain.Device{Name: "b", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	groups, err := st.ListGroups(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var auto sqlite.DeviceGroup
	for _, g := range groups {
		if g.Automatic() {
			auto = g
		}
	}
	explicit, err := st.CreateGroup(ctx, "explicit", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AddGroupMember(ctx, explicit, b); err != nil {
		t.Fatal(err)
	}
	sel := domain.TargetSelector{Groups: []string{auto.Name}}
	c, err := e.PlanCampaign(ctx, domain.UpdateCampaign{Name: "auto", TargetVersion: "7.25"}, sel)
	if err != nil {
		t.Fatal(err)
	}
	before, err := st.CampaignDevices(ctx, c)
	if err != nil || len(before) != 1 || before[0].DeviceID != a || before[0].Wave != 0 {
		t.Fatalf("frozen targets/fallback: %+v %v", before, err)
	}
	if err := st.AddGroupMember(ctx, explicit, a); err != nil {
		t.Fatal(err)
	}
	if err := st.SetDeviceGroups(ctx, b, nil); err != nil {
		t.Fatal(err)
	}
	after, err := st.CampaignDevices(ctx, c)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("planned targets changed")
	}
	if _, err := e.PlanCampaign(ctx, domain.UpdateCampaign{Name: "bad", TargetVersion: "7.25", CanaryGroupID: auto.ID}, sel); !errors.Is(err, sqlite.ErrAutomaticGroup) {
		t.Fatalf("canary: %v", err)
	}
	campaigns, err := st.ListCampaigns(ctx)
	if err != nil || len(campaigns) != 1 {
		t.Fatal("invalid canary left a campaign")
	}
}
