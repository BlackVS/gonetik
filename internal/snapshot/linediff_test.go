package snapshot

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"

	"github.com/aymanbagabas/go-udiff"
)

func TestDiffRepeatedSections(t *testing.T) {
	var c Canonicalizer
	for _, path := range []string{"/interface list member", "/ip firewall mangle", "/ip route"} {
		a := path + "\nadd name=one\nadd name=two\n"
		b := path + "\nadd name=one\n" + path + "\nadd name=two\n"
		old, new := c.Canonicalize(a), c.Canonicalize(b)
		if got := c.Diff(old, new); len(got) != 0 {
			t.Fatalf("%s: false change: %s", path, Render(got))
		}
		if got := c.Diff(new, old); len(got) != 0 {
			t.Fatalf("%s: reverse false change: %s", path, Render(got))
		}
		changed := c.Canonicalize(b + "add name=two\n")
		if got := c.Diff(new, changed); len(got) != 1 {
			t.Fatalf("%s: lost duplicate change: %v", path, got)
		}
	}
	old := c.Canonicalize("/ip firewall filter\nadd action=accept\n/ip firewall filter\nadd action=drop\n")
	new := c.Canonicalize("/ip firewall filter\nadd action=drop\nadd action=accept\n")
	if got := c.Diff(old, new); len(got) != 1 || got[0].Unified == "" {
		t.Fatal("lost rule-order change")
	}
}

func TestUnifiedDiffScatteredChanges(t *testing.T) {
	var a, b strings.Builder
	for i := 0; i < 500; i++ {
		fmt.Fprintf(&a, "add name=item%d value=old\n", i)
		v := "old"
		if i%5 == 0 {
			v = "new"
		}
		fmt.Fprintf(&b, "add name=item%d value=%s\n", i, v)
	}
	diff := UnifiedDiff("old", "new", a.String(), b.String())
	if strings.Count(diff, "\n-add ") != 100 || strings.Count(diff, "\n+add ") != 100 {
		t.Fatal("unchanged lines reported as edits")
	}
}

func TestAnchoredEditsReconstruct(t *testing.T) {
	cases := [][2]string{{"", ""}, {"", "a"}, {"a", ""}, {"a\nb\n", "b\na\n"}, {"a\r\nb\r\n", "a\nb\n"}, {"same\n", "same"}, {"α\nα\nβ", "α\nβ\nα"}}
	rng := rand.New(rand.NewSource(42))
	for n := 0; n < 300; n++ {
		var pair [2]string
		for side := range pair {
			var s strings.Builder
			for i, count := 0, rng.Intn(200); i < count; i++ {
				fmt.Fprintf(&s, "line%d\n", rng.Intn(30))
			}
			pair[side] = s.String()
		}
		cases = append(cases, pair)
	}
	for i, p := range cases {
		got, err := udiff.Apply(p[0], anchoredEdits(p[0], p[1]))
		if err != nil || got != p[1] {
			t.Fatalf("case %d: reconstruction: %v", i, err)
		}
	}
}
