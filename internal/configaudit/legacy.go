package configaudit

import (
	"fmt"
	"github.com/BlackVS/gonetik/internal/snapshot"
	"regexp"
	"strings"
)

// Legacy rules: config that RouterOS still accepts, still runs, and that
// nobody would write today — the fossil record of how a device got here.
//
// Every rule here is VERSION-AWARE (and, where the answer depends on the
// switch chip, BOARD-aware), and that is the whole difficulty: a construct can
// be a fossil on one release and simply *correct* on another. A rule that
// cannot tell the difference nags a v6 device for being a v6 device, which is
// how an audit tool teaches people to ignore it. When the version is unknown we
// say nothing rather than guess.
//
// # What a live fleet taught us (2026-07-13), and what it cost
//
// This category was first written from MikroTik's documentation alone, and
// shipped seven rules. Read against a real fleet — six routers in an OSPF mesh,
// one of them a board that shipped on 6.46.3 and was genuinely upgraded to v7 —
// four of those rules turned out to be UNFIREABLE BY CONSTRUCTION, and the
// replacements we were about to write were worthless too:
//
//   - The v6-syntax rules (`/routing ospf network`, `/routing ospf interface`,
//     `/routing ospf nbma-neighbor`, v6 `redistribute-*` instance properties)
//     searched for v6 menu names behind a `>= 7` version gate. But the upgrade
//     CONVERTS config into v7 menus — it does not carry the old syntax across.
//     The live fleet confirms it: not one of those sections exists on any v7
//     router, and every instance carries the v7 `redistribute=` list. A rule
//     gated to v7 that looks for a v6 menu can never fire. They are deleted.
//
//   - "Detect the converter's naming pattern" (instances named `default-v2`,
//     areas `backbone-v2`) looked like the obvious replacement. It is useless:
//     those names are on EVERY router in the fleet, including boards that
//     shipped with v7 and never ran v6 — the converted config was propagated to
//     new boxes by hand. The pattern identifies the fleet, not the upgrade.
//
// The lesson is in the file for the next person: a legacy rule written from
// release notes is a guess. Check it against config that actually exists, and
// be willing to delete more than you add.
//
// # Intent, and why the surviving OSPF rule reads it from the config
//
// A finding only means something relative to what a device is FOR. An OSPF
// instance with no interface-templates is a broken router if it belongs in the
// mesh, and correctly decommissioned config if it does not — the config text
// alone cannot say which, and guessing wrong in the loud direction is how you
// train people to ignore the audit.
//
// So the rule reads intent from the evidence the config does carry: a device
// that means to speak OSPF has a router-id and at least one enabled area (every
// mesh member in the observed fleet has both; the deliberately-isolated one has
// neither, and its area is disabled). Where the config cannot declare intent,
// the answer is an explicit device/segment classification — see the roadmap's
// management-authority (M0) and sites (S0) milestones — not a louder guess.

// v6InstanceProps and the v6 OSPF menu names are deliberately NOT here any
// more: see the header. They cannot appear on a v7 router, and on a v6 router
// they are simply how v6 is written.

// masterPortRE matches the pre-6.41 switch model, where one port was elected
// master and the others slaved to it. `master-port=none` is the default and
// means nothing is slaved, so the value is captured and checked in code — Go's
// regexp is RE2 and has no lookahead to exclude it in the pattern.
var masterPortRE = regexp.MustCompile(`(?m)\bmaster-port=(\S+)`)

// hasRealMasterPort reports whether any master-port= names an actual port.
func hasRealMasterPort(body string) bool {
	for _, m := range masterPortRE.FindAllStringSubmatch(body, -1) {
		if m[1] != "none" {
			return true
		}
	}
	return false
}

// routerIDRE finds a router-id on an OSPF instance line. An instance without
// one is not trying to peer with anybody.
var routerIDRE = regexp.MustCompile(`(?m)\brouter-id=(\S+)`)

// enabledLines returns a section's non-blank lines that are not disabled.
// RouterOS keeps disabled config in the export, and a disabled rule enforces
// nothing — reading it as if it were live is how an audit invents findings.
func enabledLines(body string) []string {
	var out []string
	for _, l := range strings.Split(body, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.Contains(l, "disabled=yes") {
			continue
		}
		out = append(out, l)
	}
	return out
}

// LegacyRules is the built-in legacy/upgrade-drift check set. Run it with
// RunOn/RunOnDevice so the rules can see the device's RouterOS version (and
// board) — without them they decline to fire, by design.
func LegacyRules() []Rule {
	return []Rule{
		{
			ID: "ospf-missing-interface-template", Category: CatLegacy, Severity: SevHigh,
			Description: "an OSPF instance that means to peer, but has no interface-template, runs on no interfaces",
			Check: func(c *Config) []Finding {
				if c.MajorVersion() < 7 {
					return nil
				}
				// The bug this exists for is real and documented: RouterOS 7.23
				// "fixed missing interface-template configuration which
				// previously was converted by upgrading from RouterOS v6". A
				// device hit by it runs OSPF with its templates silently absent,
				// so no adjacency forms at all.
				//
				// But only for a device that MEANS to peer. Read that from the
				// config: a router-id, and at least one enabled area. A
				// deliberately-isolated box carries neither (observed: its area
				// is disabled and the instance has no router-id) — flagging it
				// HIGH would be a loud lie about a router nobody wants in the
				// mesh.
				inst, hasInstance := c.Section("/routing ospf instance")
				if !hasInstance || len(enabledLines(inst)) == 0 {
					return nil
				}
				if !routerIDRE.MatchString(inst) {
					return nil // not trying to peer with anyone
				}
				area, hasArea := c.Section("/routing ospf area")
				if !hasArea || len(enabledLines(area)) == 0 {
					return nil // no enabled area: OSPF is not meant to run here
				}
				// Templates are what put OSPF on an interface in v7...
				if tmpl, ok := c.Section("/routing ospf interface-template"); ok && len(enabledLines(tmpl)) > 0 {
					return nil
				}
				// ...except on 7.23+, which made /routing ospf interface
				// writable ("allow adding interface configuration manually,
				// bypassing interface-template"). Manual entries with no
				// template are deliberate modern config, not this bug.
				if iface, ok := c.Section("/routing ospf interface"); ok && len(enabledLines(iface)) > 0 {
					return nil
				}
				return []Finding{{
					Section: "/routing ospf instance",
					Message: "OSPF has a router-id and an enabled area but no enabled interface-template — the templates are what put OSPF on an interface in v7, so no adjacency can form at all",
					Fix:     "add /routing ospf interface-template entries (network= or interfaces=, area=) for the links OSPF should run on. RouterOS 7.23 fixed an upgrade bug that dropped templates converted from v6 — if this device was upgraded, that is the likely cause",
				}}
			},
		},
		{
			ID: "bridge-legacy-master-port", Category: CatLegacy, Severity: SevLow,
			Description: "master-port is the pre-6.41 switching model; upgrades convert it to a bridge",
			Check: func(c *Config) []Finding {
				// master-port was replaced by hw-offloaded bridges in 6.41, and
				// upgrading past it converts the config; the parameter does not
				// exist afterwards, and 7.17 removed even the conversion. So a
				// surviving master-port= cannot be a fossil carried onto a modern
				// release — it means this box never left the pre-6.41 model. That
				// is what the finding says.
				if v := c.MajorVersion(); v == 0 || v >= 7 {
					return nil
				}
				body, ok := c.Section("/interface ethernet")
				if !ok || !hasRealMasterPort(body) {
					return nil
				}
				return []Finding{{
					Section: "/interface ethernet",
					Message: fmt.Sprintf("master-port= is in use on RouterOS %s — the switching model replaced in 6.41 by hardware-offloaded bridges; this device has not been moved off it", c.OSVersion),
					Fix:     "move these ports into a bridge with hw=yes before upgrading past 6.41; MikroTik warns that VLAN config is NOT converted for you, and 7.17 removed the conversion entirely",
				}}
			},
		},
		{
			ID: "legacy-switch-vlan-table", Category: CatLegacy, Severity: SevLow,
			Description: "the /interface ethernet switch vlan table is the old per-chip VLAN model, not bridge VLAN filtering",
			Check: func(c *Config) []Finding {
				if c.MajorVersion() == 0 {
					return nil
				}
				body, ok := c.Section("/interface ethernet switch vlan")
				if !ok || len(enabledLines(body)) == 0 {
					return nil
				}
				// This is the rule that cannot be decided from the config alone.
				// On a CRS3xx or RB5009 the switch-chip VLAN table is a fossil —
				// bridge VLAN filtering keeps hardware offload there. On a
				// multi-chip board (RB2011/3011/1100) bridge VLAN filtering
				// *disables* offload, so the switch-chip table is MikroTik's own
				// recommendation and flagging it would be wrong. Without the
				// board we are guessing, so we decline.
				if boardVLANModel(c.Board) != vlanModelBridgeFiltering {
					return nil
				}
				return []Finding{{
					Section: "/interface ethernet switch vlan",
					Message: fmt.Sprintf("VLANs are configured on the switch chip's own table; on %s bridge vlan-filtering keeps hardware offload and is the modern model", c.Board),
					Fix:     "move these VLANs to /interface bridge vlan with vlan-filtering=yes; the two models must not be mixed on the same ports. This is also the model gonetik's fabric renderer targets",
				}}
			},
		},
	}
}

// vlanModel says which VLAN model is the *correct* one for a board — which is
// what decides whether the switch-chip VLAN table is a fossil or the right
// answer. This is a deliberately small seed of the hardware profile table
// (roadmap N0), which will replace it with a generated, lab-verified matrix;
// until then an unlisted board yields vlanModelUnknown and the rule declines
// rather than guessing.
type vlanModel int

const (
	vlanModelUnknown vlanModel = iota
	// vlanModelBridgeFiltering: bridge vlan-filtering keeps hardware offload,
	// so the switch-chip table is the legacy way (CRS3xx/Prestera, 88E6393X).
	vlanModelBridgeFiltering
	// vlanModelSwitchChip: bridge vlan-filtering DISABLES hardware offload on
	// this board (older/multi-switch-chip designs), so MikroTik's own guidance
	// is the switch-chip VLAN table. Flagging it there would be wrong.
	vlanModelSwitchChip
)

// boardVLANModel classifies a board by prefix. Prefix matching, not exact
// names: MikroTik model strings carry suffixes (CRS326-24G-2S+RM) that do not
// change the switch chip.
func boardVLANModel(board string) vlanModel {
	b := strings.ToUpper(strings.TrimSpace(board))
	if b == "" {
		return vlanModelUnknown
	}
	// Modern: bridge VLAN filtering is hardware-offloaded.
	for _, p := range []string{"CRS3", "CRS5", "CCR2", "RB5009"} {
		if strings.HasPrefix(b, p) {
			return vlanModelBridgeFiltering
		}
	}
	// Multi-switch-chip boards: bridge VLAN filtering cannot be offloaded (and
	// cannot filter across chips at all), so the switch-chip table is correct.
	for _, p := range []string{"RB2011", "RB3011", "RB1100"} {
		if strings.HasPrefix(b, p) {
			return vlanModelSwitchChip
		}
	}
	return vlanModelUnknown
}

// SwitchVLANAssessmentDeclined identifies the existing board-dependent rule's
// undecidable case; recognized switch-chip models are supported, not declined.
func SwitchVLANAssessmentDeclined(canon, board string) bool {
	if boardVLANModel(board) != vlanModelUnknown {
		return false
	}
	cfg := &Config{Sections: snapshot.Sections(canon)}
	body, ok := cfg.Section("/interface ethernet switch vlan")
	return ok && len(enabledLines(body)) > 0
}
