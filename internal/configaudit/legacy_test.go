package configaudit

import (
	"strings"
	"testing"
)

// The legacy category's central contract, stated in legacy.go's own header:
// every rule is version-aware, and "when the version is unknown we say nothing
// rather than guess". A rule that nags a v6 device for being a v6 device is how
// an audit tool teaches people to ignore it. None of this was tested.

// The two fixtures below are reconstructed from a real 6-router OSPF mesh read
// over a read-only management channel on 2026-07-13 (property names, value
// shapes and the -v2 naming are the fleet's, not invented). They are the two
// cases that matter, and the fleet has one of each.

// meshMember is the healthy shape every router in the observed mesh has: a
// router-id, enabled areas, and interface-templates that put OSPF on real
// links. It must trip nothing.
const meshMember = `/routing ospf instance
add in-filter-chain=ospf-in name=default-v2 out-filter-chain=ospf-out redistribute=connected,static router-id=175.0.0.1
/routing ospf area
add area-id=0.0.0.0 instance=default-v2 name=backbone-v2
add area-id=175.0.0.0 instance=default-v2 name=area175-v2
/routing ospf interface-template
add area=backbone-v2 cost=10 interfaces=gre-Bristol networks=172.16.186.1 type=ptp
add area=area175-v2 cost=10 interfaces=bridge-lan networks=10.175.2.0/24 passive type=broadcast
`

// isolatedBox is the deliberately-decommissioned shape: an OSPF instance with
// no router-id, a disabled area, and no templates. The operator has taken this
// router out of the mesh on purpose. Flagging it HIGH ("no adjacency can
// form!") would be a loud lie about a device nobody wants in the mesh — and
// that is how an audit teaches people to ignore it.
const isolatedBox = `/routing ospf instance
add name=default-v2
/routing ospf area
add area-id=0.0.0.0 disabled=yes instance=default-v2 name=backbone-v2
`

func TestLegacyRulesDeclineWithoutAVersion(t *testing.T) {
	// Config that would trip legacy rules on a known version: OSPF with no
	// interface-template, a master-port, and a switch-chip VLAN table.
	canon := `/routing ospf instance
add name=default router-id=10.0.0.1
/interface ethernet
set ether2 master-port=ether1
/interface ethernet switch vlan
add ports=ether2,ether3 switch=switch1 vlan-id=20
`
	if fs := RunOn(canon, "", LegacyRules()); len(fs) != 0 {
		t.Fatalf("legacy rules fired with no version: %+v\nthey are version-aware by construction and must decline", fs)
	}
	// Garbage in the version field is "unknown", not a version.
	if fs := RunOn(canon, "not-a-version", LegacyRules()); len(fs) != 0 {
		t.Fatalf("legacy rules fired on an unparseable version: %+v", fs)
	}
}

func TestMajorVersion(t *testing.T) {
	cases := map[string]int{
		"7.23.1":                7,
		"6.49.10":               6,
		"7.23":                  7,
		"7":                     7,
		" 7.25beta3 (testing) ": 7,
		"7.25beta!":             0,
		"":                      0,
		"stable":                0,
		"v7.23":                 0, // we store the bare version; a "v" prefix is not ours
		"7.23.1 (stable)":       7,
	}
	for in, want := range cases {
		c := &Config{OSVersion: in}
		if got := c.MajorVersion(); got != want {
			t.Errorf("MajorVersion(%q) = %d, want %d", in, got, want)
		}
	}
}

// TestOSPFMissingTemplate covers the rule's whole contract, and every case is
// one the live fleet actually presents.
func TestOSPFMissingTemplate(t *testing.T) {
	// The bug shape: a router that MEANS to peer (router-id + enabled area)
	// whose templates are gone. This is what RouterOS 7.23 fixed an upgrade bug
	// for, and it is the only shape that earns a HIGH.
	brokenMeshMember := `/routing ospf instance
add in-filter-chain=ospf-in name=default-v2 redistribute=connected,static router-id=175.0.0.1
/routing ospf area
add area-id=0.0.0.0 instance=default-v2 name=backbone-v2
`
	if ids := findingIDs(RunOn(brokenMeshMember, "7.21.2", LegacyRules())); ids["ospf-missing-interface-template"] != 1 {
		t.Fatalf("a mesh member with no interface-template was not flagged: %v", ids)
	}
	// A v6 router is not a broken v7 router.
	if ids := findingIDs(RunOn(brokenMeshMember, "6.49.10", LegacyRules())); ids["ospf-missing-interface-template"] != 0 {
		t.Fatalf("the rule nagged a v6 device for being a v6 device: %v", ids)
	}
	// The healthy shape every real mesh router has.
	if ids := findingIDs(RunOn(meshMember, "7.22.2", LegacyRules())); len(ids) != 0 {
		t.Fatalf("a healthy mesh router tripped a legacy rule: %v", ids)
	}
}

// TestIsolatedRouterIsNotFlagged is the regression test for the finding this
// category most needed a real fleet to learn: an OSPF instance with no
// templates is only a fault on a router that belongs in the mesh. The
// deliberately-isolated box declares its intent in the config — no router-id,
// disabled area — and the rule must read that and stay silent, rather than
// raise a HIGH about a device nobody wants peering.
func TestIsolatedRouterIsNotFlagged(t *testing.T) {
	if fs := RunOn(isolatedBox, "7.23.2", LegacyRules()); len(fs) != 0 {
		t.Fatalf("a deliberately-isolated router was flagged: %+v\n"+
			"its area is disabled and its instance has no router-id — it is not trying to peer with anyone", fs)
	}
	// Each half of the intent signal matters on its own: a router-id with no
	// enabled area, and an enabled area with no router-id, are both "not
	// peering".
	noArea := "/routing ospf instance\nadd name=default-v2 router-id=1.2.3.4\n"
	if fs := RunOn(noArea, "7.23.2", LegacyRules()); len(fs) != 0 {
		t.Fatalf("an instance with no area at all was flagged: %+v", fs)
	}
	noRouterID := `/routing ospf instance
add name=default-v2
/routing ospf area
add area-id=0.0.0.0 instance=default-v2 name=backbone-v2
`
	if fs := RunOn(noRouterID, "7.23.2", LegacyRules()); len(fs) != 0 {
		t.Fatalf("an instance with no router-id was flagged: %+v", fs)
	}
}

// TestV6OSPFMenusAreNotChecked pins the deletion: four rules used to search a
// v7 export for v6 menu names (/routing ospf network, .../interface,
// .../nbma-neighbor, v6 redistribute-* properties). The v6->v7 upgrade CONVERTS
// config into v7 menus rather than carrying the old syntax across, so on a v7
// router those sections cannot exist — the live fleet has none of them, and
// every instance carries the v7 redistribute= list. Rules gated to v7 that look
// for v6 menus can never fire. If someone re-adds one, this fails.
func TestV6OSPFMenusAreNotChecked(t *testing.T) {
	// Config that would have tripped the deleted rules, were they still here.
	v6Shaped := `/routing ospf instance
add name=default-v2 redistribute-connected=as-type-1 router-id=1.2.3.4
/routing ospf area
add area-id=0.0.0.0 instance=default-v2 name=backbone-v2
/routing ospf interface-template
add area=backbone-v2 interfaces=ether1
/routing ospf network
add area=backbone network=10.0.0.0/24
/routing ospf nbma-neighbor
add address=10.0.0.2
`
	if fs := RunOn(v6Shaped, "7.23.1", LegacyRules()); len(fs) != 0 {
		t.Fatalf("a rule fired on v6 menu names in a v7 export: %+v\n"+
			"those menus do not exist on v7 — the upgrade converts them — so such a rule can only be dead weight", fs)
	}
}

// TestManualOSPFInterfaceIsNotAMissingTemplate is a regression test: RouterOS
// 7.23 made /routing ospf interface writable ("allow adding interface
// configuration manually, bypassing interface-template"). A device using only
// manual entries has OSPF on its interfaces and no template — deliberate modern
// config, not the converted-away-template bug the rule exists for.
func TestManualOSPFInterfaceIsNotAMissingTemplate(t *testing.T) {
	canon := `/routing ospf instance
add name=default router-id=10.0.0.1
/routing ospf interface
add area=backbone interface=ether1
`
	if ids := findingIDs(RunOn(canon, "7.23.1", LegacyRules())); ids["ospf-missing-interface-template"] != 0 {
		t.Fatalf("a 7.23 manual OSPF interface config was flagged as a missing template: %v", ids)
	}
}

// TestMasterPortIsAV6Finding: master-port cannot survive onto v7 — 6.41
// converts it to a bridge and 7.17 removed even the conversion. So the rule is
// really "this box never left the pre-6.41 model", and it belongs on v6.
func TestMasterPortIsAV6Finding(t *testing.T) {
	canon := "/interface ethernet\nset ether2 master-port=ether1\n"
	fs := RunOn(canon, "6.40.9", LegacyRules())
	if ids := findingIDs(fs); ids["bridge-legacy-master-port"] != 1 {
		t.Fatalf("master-port on v6 was not flagged: %v", ids)
	}
	if !strings.Contains(fs[0].Message, "6.40.9") {
		t.Fatalf("the finding does not name the version it found: %q", fs[0].Message)
	}
	// master-port=none is the default and slaves nothing.
	if ids := findingIDs(RunOn("/interface ethernet\nset ether2 master-port=none\n", "6.40.9", LegacyRules())); ids["bridge-legacy-master-port"] != 0 {
		t.Fatalf("master-port=none (the default) was flagged: %v", ids)
	}
}

// TestSwitchVLANTableNeedsTheBoard is the rule that cannot be decided from the
// config alone: the switch-chip VLAN table is a fossil on a CRS3xx and the
// *recommended* model on a multi-switch-chip RB2011, where bridge VLAN
// filtering disables hardware offload. Without the board, the rule must decline
// rather than flag the boards where it would be wrong.
func TestSwitchVLANTableNeedsTheBoard(t *testing.T) {
	canon := "/interface ethernet switch vlan\nadd ports=ether2,ether3 switch=switch1 vlan-id=20\n"
	for _, tc := range []struct {
		name  string
		board string
		want  int
	}{
		{"modern board: bridge vlan-filtering is the model", "CRS326-24G-2S+RM", 1},
		{"RB5009 is modern too", "RB5009UG+S+", 1},
		{"multi-chip board: the switch table IS the right answer", "RB2011UiAS-2HnD", 0},
		{"unknown board: decline rather than guess", "SomeFutureBoard", 0},
		{"no board at all: decline", "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ids := findingIDs(RunOnDevice(canon, "7.23.1", tc.board, LegacyRules()))
			if ids["legacy-switch-vlan-table"] != tc.want {
				t.Fatalf("board %q: rule fired %d time(s), want %d", tc.board, ids["legacy-switch-vlan-table"], tc.want)
			}
		})
	}
}

// TestRulesForSelectsCategories: the audit surfaces run one category at a time
// (`audit config` vs `audit legacy`), so the selection must be exact — and a
// typo must audit nothing rather than everything.
func TestRulesForSelectsCategories(t *testing.T) {
	sec := RulesFor(CatSecurity)
	leg := RulesFor(CatLegacy)
	ops := RulesFor(CatOperability)
	all := RulesFor()

	if len(sec) == 0 || len(leg) == 0 || len(ops) == 0 {
		t.Fatalf("empty category: security=%d legacy=%d operability=%d", len(sec), len(leg), len(ops))
	}
	// The point of this sum is that every rule is reachable by naming its
	// category: a rule in none of them can never be run deliberately, and a
	// new category that is not added here would hide its rules from this check.
	if len(all) != len(sec)+len(leg)+len(ops) {
		t.Fatalf("all=%d, but security(%d)+legacy(%d)+operability(%d)=%d — a rule belongs to no known category",
			len(all), len(sec), len(leg), len(ops), len(sec)+len(leg)+len(ops))
	}
	for _, r := range leg {
		if r.Category != CatLegacy {
			t.Fatalf("legacy selection returned rule %q in category %q", r.ID, r.Category)
		}
	}
	if got := RulesFor(Category("secrity")); len(got) != 0 {
		t.Fatalf("a misspelled category selected %d rules; it must select none", len(got))
	}
}

func TestParseCategory(t *testing.T) {
	for _, tc := range []struct {
		in    string
		cats  int
		valid bool
	}{
		{"", 0, true},    // all
		{"all", 0, true}, // all
		{"security", 1, true},
		{"legacy", 1, true},
		{"LEGACY", 1, true},   // case-insensitive
		{" legacy ", 1, true}, // trimmed
		{"bogus", 0, false},
	} {
		cats, ok := ParseCategory(tc.in)
		if ok != tc.valid {
			t.Fatalf("ParseCategory(%q): ok=%v, want %v", tc.in, ok, tc.valid)
		}
		if ok && len(cats) != tc.cats {
			t.Fatalf("ParseCategory(%q): %d categories, want %d", tc.in, len(cats), tc.cats)
		}
	}
}

// TestIncludesLegacy guards the "declined" signal: a report must only claim the
// legacy rules declined when they were actually asked for.
func TestIncludesLegacy(t *testing.T) {
	if !IncludesLegacy() {
		t.Fatal("no categories means all of them, which includes legacy")
	}
	if !IncludesLegacy(CatLegacy) || !IncludesLegacy(CatSecurity, CatLegacy) {
		t.Fatal("an explicit legacy selection includes legacy")
	}
	if IncludesLegacy(CatSecurity) {
		t.Fatal("a security-only audit must not report that legacy rules declined")
	}
}

func TestSwitchVLANAssessmentDeclined(t *testing.T) {
	for _, tc := range []struct {
		board, body string
		want        bool
	}{
		{"unknown", "/interface ethernet switch vlan\nadd ports=ether1 vlan-id=2\n", true},
		{"RB2011UiAS", "/interface ethernet switch vlan\nadd ports=ether1 vlan-id=2\n", false},
		{"RB5009UG+S+", "/interface ethernet switch vlan\nadd ports=ether1 vlan-id=2\n", false},
		{"unknown", "/interface ethernet switch vlan\nadd disabled=yes ports=ether1 vlan-id=2\n", false},
		{"unknown", "/ip service\nset telnet disabled=yes\n", false},
	} {
		if got := SwitchVLANAssessmentDeclined(tc.body, tc.board); got != tc.want {
			t.Fatalf("%s %q: %v", tc.board, tc.body, got)
		}
	}
}
