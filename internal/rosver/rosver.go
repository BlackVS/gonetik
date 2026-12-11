// Package rosver compares RouterOS version strings.
//
// It exists because security-advisory matching needs a comparison the audit's
// existing AtLeast cannot make: that helper answers major.minor questions
// ("does this version have the feature"), and an advisory fixed in 7.24.2 has
// to be told apart from 7.24.1. Patch level is the whole question.
//
// RouterOS versions are not semver. They look like 6.49.21, 7.23.4, 7.24, and
// pre-releases attach to the base with no separator: 7.25beta3, 7.19rc2. The
// grammar handled here is exactly what MikroTik publishes; anything else fails
// to parse rather than being guessed at, because a version this cannot place
// must not be silently treated as old (which would report a patched device as
// vulnerable) or as new (which would hide a real one).
package rosver

import (
	"fmt"
	"strconv"
	"strings"
)

// Version is a parsed RouterOS version.
type Version struct {
	Major, Minor, Patch int
	// Pre is a pre-release tag ("beta3", "rc2") or "" for a final release.
	// A pre-release sorts BEFORE the release it leads to: 7.25beta3 < 7.25.
	Pre string
	raw string
}

func (v Version) String() string { return v.raw }

// Train is the release line a version belongs to — "7.24" for 7.24.1.
//
// This is the unit an advisory names a fix in. MikroTik ships one fixed
// version per train (6.49.21, 7.23.4, 7.24.2), because an operator on a
// long-term train will not jump to a stable one to take a patch, and telling
// them to is advice they will rightly ignore.
func (v Version) Train() string { return fmt.Sprintf("%d.%d", v.Major, v.Minor) }

// Parse reads a RouterOS version string.
func Parse(s string) (Version, error) {
	raw := strings.TrimSpace(s)
	// `/system/resource` reports "7.24.2 (stable)"; the channel is not part of
	// the version and carries no ordering.
	if i := strings.IndexByte(raw, ' '); i > 0 {
		raw = raw[:i]
	}
	if raw == "" {
		return Version{}, fmt.Errorf("empty version")
	}

	v := Version{raw: raw}
	rest := raw
	// A pre-release tag is glued to the numbers: 7.25beta3. Split at the first
	// letter, which no numeric component can contain.
	for i := 0; i < len(rest); i++ {
		if c := rest[i]; c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
			v.Pre, rest = strings.ToLower(rest[i:]), rest[:i]
			break
		}
	}
	rest = strings.TrimSuffix(rest, ".")
	parts := strings.Split(rest, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return Version{}, fmt.Errorf("%q is not a RouterOS version (want major.minor[.patch][pre])", s)
	}
	nums := make([]int, len(parts))
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return Version{}, fmt.Errorf("%q is not a RouterOS version (%q is not a number)", s, p)
		}
		nums[i] = n
	}
	v.Major, v.Minor = nums[0], nums[1]
	if len(nums) == 3 {
		v.Patch = nums[2]
	}
	return v, nil
}

// Compare orders two versions: -1 if a < b, 0 if equal, +1 if a > b.
func Compare(a, b Version) int {
	for _, p := range [][2]int{{a.Major, b.Major}, {a.Minor, b.Minor}, {a.Patch, b.Patch}} {
		if p[0] != p[1] {
			if p[0] < p[1] {
				return -1
			}
			return 1
		}
	}
	// Same numbers: a pre-release precedes the final release it leads to, and
	// beta precedes rc. Within either prerelease type, compare build numbers
	// numerically: beta9 precedes beta10.
	switch {
	case a.Pre == b.Pre:
		return 0
	case a.Pre == "":
		return 1
	case b.Pre == "":
		return -1
	default:
		return comparePrerelease(a.Pre, b.Pre)
	}
}

func comparePrerelease(a, b string) int {
	for _, prefix := range []string{"beta", "rc"} {
		x, ax := strings.CutPrefix(a, prefix)
		y, bx := strings.CutPrefix(b, prefix)
		if !ax || !bx || x == "" || y == "" || strings.Trim(x, "0123456789") != "" || strings.Trim(y, "0123456789") != "" {
			continue
		}
		x, y = strings.TrimLeft(x, "0"), strings.TrimLeft(y, "0")
		if len(x) < len(y) {
			return -1
		}
		if len(x) > len(y) {
			return 1
		}
		return strings.Compare(x, y)
	}
	return strings.Compare(a, b)
}

// Less reports whether a is older than b.
func Less(a, b Version) bool { return Compare(a, b) < 0 }

// Newer reports whether offered is a strictly newer, parseable RouterOS version.
// Unknown versions are not upgrade recommendations. Channel transitions use
// their separate explicit workflow, not this ordinary-update predicate.
func Newer(installed, offered string) bool {
	current, currentErr := Parse(installed)
	latest, latestErr := Parse(offered)
	return currentErr == nil && latestErr == nil && Less(current, latest)
}
