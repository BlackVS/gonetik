package snapshot

import (
	"strings"
	"testing"
)

// exportA and exportB describe the SAME router state, but as RouterOS may
// legitimately print it two different ways: entries reordered within
// order-insensitive sections AND key=value arguments reordered within lines.
// The canonical hash must be identical.
const exportA = `# 2026-07-05 12:00:00 by RouterOS 7.23.1
# software id = ABCD-1234
# model = CHR
# serial number = 000000000000
/ip pool
add name=vpn ranges=10.99.0.10-10.99.0.250
add name=lan ranges=192.168.88.10-192.168.88.254
/ip dns static
add address=192.168.88.1 name=router.lan ttl=1d
add address=192.168.88.2 comment="file server" name=nas.lan
/ip firewall filter
add action=accept chain=input connection-state=established,related
add action=drop chain=input in-interface=ether1
/interface wireguard
add listen-port=13231 mtu=1420 name=wg0 private-key=\
    "aaaabbbbccccddddeeeeffffgggghhhhiiiijjjjkkk="
`

const exportB = `# 2026-07-06 09:30:00 by RouterOS 7.23.1
# software id = ABCD-1234
# model = CHR
# serial number = 000000000000
/ip pool
add ranges=192.168.88.10-192.168.88.254 name=lan
add ranges=10.99.0.10-10.99.0.250 name=vpn
/ip dns static
add comment="file server" address=192.168.88.2 name=nas.lan
add ttl=1d name=router.lan address=192.168.88.1
/ip firewall filter
add action=accept chain=input connection-state=established,related
add action=drop chain=input in-interface=ether1
/interface wireguard
add name=wg0 mtu=1420 listen-port=13231 private-key=\
    "aaaabbbbccccddddeeeeffffgggghhhhiiiijjjjkkk="
`

func TestShuffledExportSameHash(t *testing.T) {
	var c Canonicalizer
	a, b := c.Canonicalize(exportA), c.Canonicalize(exportB)
	if a.Hash() != b.Hash() {
		t.Fatalf("same state hashed differently:\n--- A ---\n%s\n--- B ---\n%s", a.Text(), b.Text())
	}
	if diffs := c.Diff(a, b); len(diffs) != 0 {
		t.Fatalf("phantom diff on unchanged state: %s", Render(diffs))
	}
}

func TestRealChangeDetected(t *testing.T) {
	var c Canonicalizer
	a := c.Canonicalize(exportA)
	changed := strings.Replace(exportB, "ttl=1d", "ttl=4h", 1)
	b := c.Canonicalize(changed)
	if a.Hash() == b.Hash() {
		t.Fatal("property change not detected")
	}
	diffs := c.Diff(a, b)
	if len(diffs) != 1 || diffs[0].Path != "/ip dns static" {
		t.Fatalf("diff sections: %+v", diffs)
	}
	r := Render(diffs)
	if !strings.Contains(r, "- add address=192.168.88.1 name=router.lan ttl=1d") ||
		!strings.Contains(r, "+ add address=192.168.88.1 name=router.lan ttl=4h") {
		t.Fatalf("render:\n%s", r)
	}
}

func TestFirewallOrderIsSemantic(t *testing.T) {
	var c Canonicalizer
	a := c.Canonicalize(exportA)
	// Swap the two firewall rules: same set, different order — a REAL change.
	swapped := strings.Replace(exportB,
		"add action=accept chain=input connection-state=established,related\nadd action=drop chain=input in-interface=ether1",
		"add action=drop chain=input in-interface=ether1\nadd action=accept chain=input connection-state=established,related", 1)
	b := c.Canonicalize(swapped)
	if a.Hash() == b.Hash() {
		t.Fatal("firewall rule reorder not detected — rule order is semantics")
	}
	diffs := c.Diff(a, b)
	if len(diffs) != 1 || diffs[0].Path != "/ip firewall filter" || diffs[0].Unified == "" {
		t.Fatalf("expected unified diff for firewall section: %+v", diffs)
	}
}

func TestContinuationJoin(t *testing.T) {
	var c Canonicalizer
	e := c.Canonicalize(exportA)
	txt := e.Text()
	if !strings.Contains(txt, `private-key="aaaabbbbccccddddeeeeffffgggghhhhiiiijjjjkkk="`) {
		t.Fatalf("continuation not joined:\n%s", txt)
	}
}

func TestQuotedValuesSurviveTokenizing(t *testing.T) {
	var c Canonicalizer
	e := c.Canonicalize("/ip dns static\nadd comment=\"a b = c\" name=x.lan address=1.2.3.4\n")
	line := e.Sections[0].Entries[0].String()
	if line != `add address=1.2.3.4 comment="a b = c" name=x.lan` {
		t.Fatalf("canonical line: %q", line)
	}
}

func TestBracketSelectorIsRef(t *testing.T) {
	var c Canonicalizer
	e := c.Canonicalize("/interface ethernet\nset [ find default-name=ether1 ] name=wan speed=1G-baseT-full\n")
	en := e.Sections[0].Entries[0]
	if len(en.Ref) != 1 || en.Ref[0] != "[ find default-name=ether1 ]" {
		t.Fatalf("ref: %q", en.Ref)
	}
	if en.String() != "set [ find default-name=ether1 ] name=wan speed=1G-baseT-full" {
		t.Fatalf("line: %q", en.String())
	}
}

func TestSectionAddRemove(t *testing.T) {
	var c Canonicalizer
	a := c.Canonicalize(exportA)
	b := c.Canonicalize(exportA + "/ip route\nadd dst-address=0.0.0.0/0 gateway=192.168.88.254\n")
	diffs := c.Diff(a, b)
	if len(diffs) != 1 || diffs[0].Path != "/ip route" || len(diffs[0].Added) != 1 {
		t.Fatalf("diffs: %+v", diffs)
	}
}

// TestDuplicateEntryRemovalDetected is a regression test for a multiset bug:
// a set-membership diff would see the identical line still present (from the
// surviving duplicate) and miss that one copy was removed.
func TestDuplicateEntryRemovalDetected(t *testing.T) {
	const dup = "/ip dns static\n" +
		"add address=192.168.88.1 name=router.lan ttl=1d\n" +
		"add address=192.168.88.1 name=router.lan ttl=1d\n"
	const single = "/ip dns static\n" +
		"add address=192.168.88.1 name=router.lan ttl=1d\n"

	var c Canonicalizer
	a := c.Canonicalize(dup)
	b := c.Canonicalize(single)
	diffs := c.Diff(a, b)
	if len(diffs) != 1 || diffs[0].Path != "/ip dns static" {
		t.Fatalf("diffs: %+v", diffs)
	}
	if len(diffs[0].Removed) != 1 || len(diffs[0].Added) != 0 {
		t.Fatalf("want one removed line and none added, got Removed=%v Added=%v", diffs[0].Removed, diffs[0].Added)
	}
}
