package snapshot

import (
	"fmt"
	"strings"
)

// SectionDiff is the change set for one section path.
type SectionDiff struct {
	Path    string
	Added   []string // canonical entry lines present only in the new export
	Removed []string // canonical entry lines present only in the old export
	// Unified is set instead of Added/Removed for order-sensitive sections,
	// where position matters and a positional diff tells the truth better.
	Unified string
}

// Diff compares two canonical exports section by section. An empty result
// means no change.
func (c Canonicalizer) Diff(old, new *Export) []SectionDiff {
	oldByPath := map[string]Section{}
	for _, s := range old.Sections {
		group := oldByPath[s.Path]
		group.Path = s.Path
		group.Entries = append(group.Entries, s.Entries...)
		oldByPath[s.Path] = group
	}
	newByPath := map[string]Section{}
	for _, s := range new.Sections {
		group := newByPath[s.Path]
		group.Path = s.Path
		group.Entries = append(group.Entries, s.Entries...)
		newByPath[s.Path] = group
	}

	var out []SectionDiff
	seen := map[string]bool{}
	for _, s := range append(append([]Section{}, old.Sections...), new.Sections...) {
		if seen[s.Path] {
			continue
		}
		seen[s.Path] = true
		o, n := oldByPath[s.Path], newByPath[s.Path]
		if d, changed := c.diffSection(s.Path, o, n); changed {
			out = append(out, d)
		}
	}
	return out
}

func (c Canonicalizer) diffSection(path string, o, n Section) (SectionDiff, bool) {
	oldLines := entryLines(o)
	newLines := entryLines(n)

	if c.isOrderSensitive(path) {
		u := UnifiedDiff("old", "new", joinLines(oldLines), joinLines(newLines))
		if u == "" {
			return SectionDiff{}, false
		}
		return SectionDiff{Path: path, Unified: u}, true
	}

	// Multiset diff: track remaining counts rather than plain set membership,
	// so a duplicate entry line that's only partially added/removed is
	// reported correctly instead of being masked by "the line exists".
	d := SectionDiff{Path: path}
	remaining := toMultiset(oldLines)
	for _, l := range newLines {
		if remaining[l] > 0 {
			remaining[l]--
		} else {
			d.Added = append(d.Added, l)
		}
	}
	remaining = toMultiset(newLines)
	for _, l := range oldLines {
		if remaining[l] > 0 {
			remaining[l]--
		} else {
			d.Removed = append(d.Removed, l)
		}
	}
	return d, len(d.Added)+len(d.Removed) > 0
}

// Render formats a diff for humans (notifications, TUI, MCP output).
func Render(diffs []SectionDiff) string {
	var b strings.Builder
	for _, d := range diffs {
		fmt.Fprintf(&b, "%s\n", d.Path)
		if d.Unified != "" {
			b.WriteString(d.Unified)
			continue
		}
		for _, l := range d.Removed {
			fmt.Fprintf(&b, "- %s\n", l)
		}
		for _, l := range d.Added {
			fmt.Fprintf(&b, "+ %s\n", l)
		}
	}
	return b.String()
}

func entryLines(s Section) []string {
	out := make([]string, len(s.Entries))
	for i, e := range s.Entries {
		out[i] = e.String()
	}
	return out
}

func joinLines(ls []string) string {
	if len(ls) == 0 {
		return ""
	}
	return strings.Join(ls, "\n") + "\n"
}

func toMultiset(ls []string) map[string]int {
	m := make(map[string]int, len(ls))
	for _, l := range ls {
		m[l]++
	}
	return m
}
