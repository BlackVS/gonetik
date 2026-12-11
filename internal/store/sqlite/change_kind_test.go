package sqlite

import (
	"context"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
)

func TestChangePlanKindIncludesLegacyScripts(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	devID, err := s.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		script string
		want   domain.ChangePlanKind
	}{
		{"/ip firewall filter add chain=input action=drop", domain.ChangeKindFirewall},
		{"/system script run stored", domain.ChangeKindGuarded},
		{"/system identity set name=test", domain.ChangeKindPlain},
	} {
		id, err := s.CreateChangePlan(ctx, domain.ChangePlan{Script: tc.script}, []int64{devID})
		if err != nil {
			t.Fatal(err)
		}
		var saved domain.ChangePlanKind
		if err := s.db.QueryRowContext(ctx, `SELECT kind FROM change_plans WHERE id=?`, id).Scan(&saved); err != nil {
			t.Fatal(err)
		}
		if saved != tc.want {
			t.Errorf("persisted kind=%q want%q", saved, tc.want)
		}
		if _, err := s.db.ExecContext(ctx, `UPDATE change_plans SET kind='' WHERE id=?`, id); err != nil {
			t.Fatal(err)
		}
		p, err := s.GetChangePlan(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if p.Kind != tc.want {
			t.Errorf("legacy kind=%q want%q", p.Kind, tc.want)
		}
		plans, err := s.ListChangePlans(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if plans[0].ID != id || plans[0].Kind != tc.want {
			t.Fatalf("legacy list differs: %+v", plans)
		}
	}
}
