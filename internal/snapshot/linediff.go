package snapshot

import (
	"sort"
	"strings"

	"github.com/aymanbagabas/go-udiff"
)

// UnifiedDiff aligns unchanged unique lines before comparing the gaps. The
// vendored line differ bounds its edit search, which otherwise turns many
// scattered edits into a large replacement. Anchors preserve line order;
// repeated lines are compared within the gaps, never treated as a set.
func UnifiedDiff(oldLabel, newLabel, before, after string) string {
	edits := anchoredEdits(before, after)
	result, err := udiff.ToUnified(oldLabel, newLabel, before, edits, udiff.DefaultContextLines)
	if err != nil {
		// Preserve a truthful comparison if the alignment cannot be formatted.
		return udiff.Unified(oldLabel, newLabel, before, after)
	}
	return result
}

func anchoredEdits(before, after string) []udiff.Edit {
	split := func(s string) ([]string, []int) {
		lines := strings.SplitAfter(s, "\n")
		if lines[len(lines)-1] == "" {
			lines = lines[:len(lines)-1]
		}
		offsets := make([]int, len(lines)+1)
		for i, line := range lines {
			offsets[i+1] = offsets[i] + len(line)
		}
		return lines, offsets
	}
	a, ao := split(before)
	b, bo := split(after)
	var edits []udiff.Edit
	var compare func(int, int, int, int, int)
	compare = func(al, ar, bl, br, depth int) {
		for al < ar && bl < br && a[al] == b[bl] {
			al++
			bl++
		}
		for al < ar && bl < br && a[ar-1] == b[br-1] {
			ar--
			br--
		}
		if al == ar && bl == br {
			return
		}
		var anchors []lineAnchor
		// Bound adversarial nested partitions. Each level scans disjoint ranges;
		// fallback retains the existing bounded differ rather than quadratic LCS.
		if depth < 32 {
			anchors = uniqueLineAnchors(a[al:ar], b[bl:br])
		}
		if len(anchors) == 0 {
			for _, edit := range udiff.Lines(before[ao[al]:ao[ar]], after[bo[bl]:bo[br]]) {
				edit.Start += ao[al]
				edit.End += ao[al]
				edits = append(edits, edit)
			}
			return
		}
		ai, bi := al, bl
		for _, anchor := range anchors {
			x, y := al+anchor.a, bl+anchor.b
			compare(ai, x, bi, y, depth+1)
			ai, bi = x+1, y+1
		}
		compare(ai, ar, bi, br, depth+1)
	}
	compare(0, len(a), 0, len(b), 0)
	return edits
}

type lineAnchor struct{ a, b int }

// Longest increasing subsequence of positions of lines unique on both sides.
// O(n log n) time, O(n) memory, with deterministic ties in original line order.
func uniqueLineAnchors(a, b []string) []lineAnchor {
	type occurrence struct{ index, count int }
	left := make(map[string]occurrence, len(a))
	right := make(map[string]occurrence, len(b))
	for _, s := range a {
		v := left[s]
		v.count++
		left[s] = v
	}
	for i, s := range b {
		v := right[s]
		v.index = i
		v.count++
		right[s] = v
	}
	var candidates []lineAnchor
	for i, s := range a {
		if left[s].count == 1 && right[s].count == 1 {
			candidates = append(candidates, lineAnchor{i, right[s].index})
		}
	}
	var tails []int
	prev := make([]int, len(candidates))
	for i, p := range candidates {
		j := sort.Search(len(tails), func(j int) bool { return candidates[tails[j]].b >= p.b })
		prev[i] = -1
		if j > 0 {
			prev[i] = tails[j-1]
		}
		if j == len(tails) {
			tails = append(tails, i)
		} else {
			tails[j] = i
		}
	}
	result := make([]lineAnchor, len(tails))
	if len(tails) > 0 {
		i := tails[len(tails)-1]
		for j := len(result) - 1; j >= 0; j-- {
			result[j] = candidates[i]
			i = prev[i]
		}
	}
	return result
}
