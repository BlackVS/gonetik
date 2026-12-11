package domain

import (
	"strings"
	"testing"
)

// The chain table is the one place a chain is classified, and the derived views
// must follow it — including for names that are NOT in it, which is where the
// guards actually bite.
func TestDerivedChainViewsFollowTheTable(t *testing.T) {
	all := Chains()
	if len(all) == 0 {
		t.Fatal("no chains")
	}
	for _, c := range all {
		if c.Name == "" {
			t.Error("a chain with no name would render as a blank option")
		}
		if !KnownChain(c.Name) {
			t.Errorf("KnownChain(%q) is false for a chain in the table", c.Name)
		}
		if ProductionChain(c.Name) != c.Production {
			t.Errorf("ProductionChain(%q) disagrees with the table", c.Name)
		}
		// Every chain is nameable at a command line, one-way ones included:
		// naming it there is deliberate. So all of them belong in the help.
		if !strings.Contains(ChainChoices(), c.Name) {
			t.Errorf("ChainChoices() omits %q, telling an operator a chain gonetik accepts does not "+
				"exist: %s", c.Name, ChainChoices())
		}
	}
}

// A name that is NOT in the table is the case every caller depends on:
// checkChainFlag and the API's badChain both delegate to KnownChain, and
// ProductionChain decides whether an unattended campaign may follow a chain.
//
// Walking the table only for names that are in it would pass even if these
// returned true on fallthrough.
func TestUnknownChainNamesAreRejected(t *testing.T) {
	for _, name := range []string{
		"stabel",    // the realistic case: a typo, written to the device and kept
		"stab",      // a prefix, in case matching ever loosens
		"STABLE",    // RouterOS chain names are lower case
		"stable ",   // trailing space from a copy-paste
		"v7-stable", // plausible invention
		"",          // the default: callers accept it as "leave the device alone", but it
		// is not a chain, and folding that acceptance into KnownChain would make
		// the API treat an empty chain as a recognised one.
	} {
		if KnownChain(name) {
			t.Errorf("KnownChain(%q) is true: an unrecognised chain is written to the router with "+
				"`/system/package/update/set` and stays there", name)
		}
		if ProductionChain(name) {
			t.Errorf("ProductionChain(%q) is true: an unpinned campaign would follow a chain that "+
				"does not exist", name)
		}
	}
	// The empty name is special: not a known chain, but the accepted default
	// meaning "leave the device on whatever it is configured for". Callers
	// special-case it, so it must not be in any list.
	for _, name := range append(ChainNames(), PickableChains()...) {
		if name == "" {
			t.Error("an empty name is in a chain list, so it would render as a blank picker option")
		}
	}
}

// Which chains an unattended campaign may follow when nobody pinned a version.
// Named, for the same reason as the picker check below.
func TestOnlyVettedChainsCountAsProduction(t *testing.T) {
	for _, name := range []string{"testing", "development", "upgrade"} {
		if ProductionChain(name) {
			t.Errorf("%q counts as production: an unpinned campaign would reboot the fleet onto a "+
				"build MikroTik does not ship for production", name)
		}
	}
	for _, name := range []string{"stable", "long-term"} {
		if !ProductionChain(name) {
			t.Errorf("%q is not production, so an unpinned campaign would skip the whole fleet", name)
		}
	}
}

// Pickable is opt-in, so a chain added without classifying it stays out of
// every dropdown rather than being offered by default.
func TestOnlyPickableChainsAreOffered(t *testing.T) {
	pickable := map[string]bool{}
	for _, name := range PickableChains() {
		pickable[name] = true
		if !KnownChain(name) {
			t.Errorf("PickableChains offers %q, which is not in the table", name)
		}
	}

	excluded := 0
	for _, c := range Chains() {
		if c.Pickable != pickable[c.Name] {
			t.Errorf("chain %q: table says Pickable=%v, PickableChains says %v",
				c.Name, c.Pickable, pickable[c.Name])
		}
		if !c.Pickable {
			excluded++
		}
	}
	if excluded == 0 {
		t.Error("every chain is pickable, so this test cannot show that the filter excludes anything")
	}

	// `upgrade` by name, not by its own classification: comparing the derived
	// list to the field it is built from holds however the field is set.
	for _, name := range PickableChains() {
		if name == "upgrade" {
			t.Error("`upgrade` is offered in pickers: it takes a v6 device to v7 with no route " +
				"back, so one wrong click strands a router")
		}
	}
}
