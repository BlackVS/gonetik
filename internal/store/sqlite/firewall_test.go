package sqlite

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

func testFWPolicy() domain.FWPolicy {
	exp := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	return domain.FWPolicy{
		Zones: []domain.FWZone{
			{Name: "lan", Role: domain.FWRoleInternal, IntraZone: "allow"},
			{Name: "wan", Role: domain.FWRoleExternal, IntraZone: "allow"},
		},
		Bindings: []domain.FWZoneBinding{
			{Zone: "lan", Device: "r1", Kind: domain.FWBindInterface, Value: "bridge-lan"},
			{Zone: "lan", Device: "r1", Kind: domain.FWBindSubnet, Value: "10.10.0.0/16"},
			{Zone: "wan", Device: "r1", Kind: domain.FWBindInterface, Value: "ether1"},
		},
		Groups:  []domain.FWGroup{{Name: "admin", Comment: "the operators"}},
		Members: []domain.FWGroupMember{{Group: "admin", Address: "10.90.0.5", Comment: "vvs", ExpiresAt: exp}},
		Services: []domain.FWService{
			{Name: "mgmt", Ports: []string{"22/tcp", "443/tcp"}},
		},
		Guardrails: []domain.FWGuardrail{{
			Src: domain.FWEndpoint{Kind: domain.FWEndpointZone, Name: "wan"},
			Dst: domain.FWEndpoint{Kind: domain.FWEndpointSelf},
			Why: "the internet does not manage routers",
		}},
		Grants: []domain.FWGrant{{
			Group: "admin", Dst: domain.FWEndpoint{Kind: domain.FWEndpointSelf},
			Service: "mgmt", Why: "admins manage routers",
		}},
		PairRules: []domain.FWPairRule{{
			FromZone: "lan", ToZone: "wan", Position: 10,
			Action: domain.FWActionAllow, Service: "mgmt", Why: "example",
		}},
		PairDefaults: []domain.FWPairDefault{{FromZone: "lan", ToZone: "wan", Action: domain.FWActionAccept}},
		Publishes: []domain.FWPublish{{
			Name: "web", Device: "r1", FromZone: "wan", ToAddr: "10.10.0.5",
			Service: "mgmt", Why: "example",
		}},
		Tests: []domain.FWTest{{
			Name:    "t1",
			From:    domain.FWTestEndpoint{Group: "admin"},
			To:      domain.FWTestEndpoint{Zone: domain.FWZoneSelf},
			Service: "mgmt", Expect: domain.FWActionAllow,
		}},
		MgmtSources: []string{"10.0.0.10"},
	}
}

func TestFWPolicyRoundTrip(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()

	// An empty store yields an empty policy.
	empty, err := s.LoadFWPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(empty.Zones) != 0 || len(empty.MgmtSources) != 0 {
		t.Fatalf("empty store should load an empty policy, got %+v", empty)
	}

	want := testFWPolicy()
	if err := s.ReplaceFWPolicy(ctx, want); err != nil {
		t.Fatal(err)
	}
	got, err := s.LoadFWPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip mismatch:\n got %+v\nwant %+v", got, want)
	}

	// Replace-all means replace: a second import does not accumulate.
	want.Zones = want.Zones[:1]
	want.Bindings = want.Bindings[:2]
	want.Guardrails = nil
	want.PairRules = nil
	want.PairDefaults = nil
	want.Publishes = nil
	if err := s.ReplaceFWPolicy(ctx, want); err != nil {
		t.Fatal(err)
	}
	got, err = s.LoadFWPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Zones) != 1 || len(got.Guardrails) != 0 {
		t.Fatalf("replace did not replace: %+v", got)
	}
}

func TestFWMembershipOps(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if err := s.ReplaceFWPolicy(ctx, testFWPolicy()); err != nil {
		t.Fatal(err)
	}

	// The daily operations work without a full document round trip...
	if err := s.AddFWGroupMember(ctx, domain.FWGroupMember{Group: "admin", Address: "10.90.0.9"}); err != nil {
		t.Fatal(err)
	}
	// ...re-adding refreshes rather than duplicating...
	if err := s.AddFWGroupMember(ctx, domain.FWGroupMember{Group: "admin", Address: "10.90.0.9", Comment: "oncall"}); err != nil {
		t.Fatal(err)
	}
	p, err := s.LoadFWPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Members) != 2 {
		t.Fatalf("want 2 members, got %+v", p.Members)
	}
	// ...and a dangling group is refused, not silently created.
	if err := s.AddFWGroupMember(ctx, domain.FWGroupMember{Group: "nope", Address: "10.0.0.1"}); err == nil {
		t.Fatal("adding to a nonexistent group must fail")
	}

	ok, err := s.RemoveFWGroupMember(ctx, "admin", "10.90.0.9")
	if err != nil || !ok {
		t.Fatalf("remove: ok=%v err=%v", ok, err)
	}
	if ok, _ = s.RemoveFWGroupMember(ctx, "admin", "10.90.0.9"); ok {
		t.Fatal("second remove should report nothing to remove")
	}

	// Bindings: exclusivity is enforced by the store too — rebinding a value
	// bound to another zone fails instead of silently moving it.
	if err := s.BindFWZone(ctx, domain.FWZoneBinding{Zone: "wan", Device: "r1", Kind: domain.FWBindInterface, Value: "bridge-lan"}); err == nil {
		t.Fatal("binding an interface already bound to another zone must fail")
	}
	if err := s.BindFWZone(ctx, domain.FWZoneBinding{Zone: "lan", Device: "r2", Kind: domain.FWBindInterface, Value: "bridge-lan"}); err != nil {
		t.Fatalf("the same value on another device is fine: %v", err)
	}
	// Unbind must name the zone: the wrong zone is a no-op, not a delete.
	r2 := domain.FWZoneBinding{Zone: "lan", Device: "r2", Kind: domain.FWBindInterface, Value: "bridge-lan"}
	wrong := r2
	wrong.Zone = "wan"
	if ok, err = s.UnbindFWZone(ctx, wrong); err != nil || ok {
		t.Fatalf("unbind with the wrong zone: ok=%v err=%v", ok, err)
	}
	ok, err = s.UnbindFWZone(ctx, r2)
	if err != nil || !ok {
		t.Fatalf("unbind: ok=%v err=%v", ok, err)
	}
}

func TestFWRevisions(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	id1, err := s.AddFWRevision(ctx, "cli", "initial import", "version: 1\n")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddFWRevision(ctx, "cli", "second", "version: 1\nzones: []\n"); err != nil {
		t.Fatal(err)
	}
	list, err := s.ListFWRevisions(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].Note != "second" {
		t.Fatalf("want newest first, got %+v", list)
	}
	if list[0].YAML != "" {
		t.Fatal("listing must not carry bodies")
	}
	rev, err := s.GetFWRevision(ctx, id1)
	if err != nil || rev.YAML != "version: 1\n" {
		t.Fatalf("get revision: %+v err=%v", rev, err)
	}
}
