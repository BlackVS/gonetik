package rosver

import "testing"

// Every string here is a shape MikroTik actually publishes or RouterOS
// actually reports — the fleet's own versions, the September 2026 advisory's
// fixed versions, and the "(stable)" suffix `/system/resource` returns.
func TestParseTheShapesRouterOSActuallyUses(t *testing.T) {
	for _, tc := range []struct {
		in              string
		maj, min, patch int
		pre, train      string
	}{
		{"7.24.2", 7, 24, 2, "", "7.24"},
		{"7.23.1", 7, 23, 1, "", "7.23"},
		{"6.49.21", 6, 49, 21, "", "6.49"},
		{"7.24", 7, 24, 0, "", "7.24"},
		{"7.25beta3", 7, 25, 0, "beta3", "7.25"},
		{"7.19rc2", 7, 19, 0, "rc2", "7.19"},
		{"7.23.1 (stable)", 7, 23, 1, "", "7.23"},
		{"  7.24.2  ", 7, 24, 2, "", "7.24"},
	} {
		v, err := Parse(tc.in)
		if err != nil {
			t.Errorf("Parse(%q): %v", tc.in, err)
			continue
		}
		if v.Major != tc.maj || v.Minor != tc.min || v.Patch != tc.patch || v.Pre != tc.pre {
			t.Errorf("Parse(%q) = %d.%d.%d pre=%q, want %d.%d.%d pre=%q",
				tc.in, v.Major, v.Minor, v.Patch, v.Pre, tc.maj, tc.min, tc.patch, tc.pre)
		}
		if v.Train() != tc.train {
			t.Errorf("Parse(%q).Train() = %q, want %q", tc.in, v.Train(), tc.train)
		}
	}
}

// A version this cannot place must FAIL, not be guessed at. Treating it as old
// reports a patched device as vulnerable; treating it as new hides a real one.
// Both are worse than saying "I cannot tell".
func TestParseRefusesWhatItCannotPlace(t *testing.T) {
	for _, in := range []string{"", "  ", "7", "stable", "v7.24.2", "7.24.2.1", "7.x", "7..2", "-7.24"} {
		if v, err := Parse(in); err == nil {
			t.Errorf("Parse(%q) = %+v, want an error — a version that cannot be placed must not be ordered", in, v)
		}
	}
}

func TestCompareOrdersTheFleetAndTheAdvisory(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want int
		why  string
	}{
		// The September 2026 advisory against this project's own fleet.
		{"7.24.1", "7.24.2", -1, "ccr1036 is one patch behind its train's fix"},
		{"7.23.1", "7.23.4", -1, "chr-723 is three patches behind its train's fix"},
		{"7.24.2", "7.24.2", 0, "chr-724 is exactly on the fix"},
		{"7.24.3", "7.24.2", 1, "a later patch is still fixed"},
		{"7.25beta9", "7.25beta10", -1, "numeric beta build ordering"},
		{"7.25rc9", "7.25rc10", -1, "numeric rc build ordering"},
		{"7.25beta99", "7.25beta100", -1, "three-digit boundary"},
		{"7.25beta10", "7.25beta010", 0, "numeric equality"},
		// Trains do not compare across each other for a fix, but they do order.
		{"6.49.21", "7.23.4", -1, "6.x precedes 7.x"},
		{"7.23.4", "7.24.2", -1, "an earlier train's fix is not a later train's"},
		// Pre-releases precede the release they lead to.
		{"7.25beta3", "7.25", -1, "a beta comes before the release"},
		{"7.25beta3", "7.25.0", -1, "and before its explicit .0"},
		{"7.25beta3", "7.25rc1", -1, "beta before rc, the order MikroTik ships them"},
		{"7.25beta3", "7.25beta3", 0, "identical"},
		{"7.24", "7.24.0", 0, "an omitted patch is zero"},
	} {
		a, err := Parse(tc.a)
		if err != nil {
			t.Fatalf("Parse(%q): %v", tc.a, err)
		}
		b, err := Parse(tc.b)
		if err != nil {
			t.Fatalf("Parse(%q): %v", tc.b, err)
		}
		if got := Compare(a, b); got != tc.want {
			t.Errorf("Compare(%s, %s) = %d, want %d — %s", tc.a, tc.b, got, tc.want, tc.why)
		}
		if got := Compare(b, a); got != -tc.want {
			t.Errorf("Compare(%s, %s) = %d, want %d (the reverse must mirror)", tc.b, tc.a, got, -tc.want)
		}
	}
}
