package rosparse

import (
	"regexp"
	"strings"
)

// ParseColumnsTable parses the fixed-width tabular output some commands
// produce (`/tool traceroute`, `print stats`):
//
//	Flags: X - DISABLED
//	Columns: ADDRESS, LOSS, SENT, ...
//	#  ADDRESS    LOSS  SENT ...
//	;;; a comment attached to the next row
//	0  192.0.2.1  0%       1 ...
//
// Column boundaries are taken from the header row's label positions. Row
// text before the first column is the item number/flags; ";;;" lines set
// the following row's "comment". Column labels become lowercase keys.
func ParseColumnsTable(out string) []Record {
	var lines []string
	for _, l := range strings.Split(out, "\n") {
		lines = append(lines, strings.TrimRight(l, "\r"))
	}

	// Locate the "Columns:" declaration and the header row after it.
	var cols []string
	header := -1
	for i, l := range lines {
		t := strings.TrimSpace(l)
		if rest, ok := strings.CutPrefix(t, "Columns:"); ok {
			for _, c := range strings.Split(rest, ",") {
				if c = strings.TrimSpace(c); c != "" {
					cols = append(cols, c)
				}
			}
			// The declaration itself may wrap onto continuation lines that
			// end with ','; consume until a line not ending in ','.
			j := i
			for strings.HasSuffix(strings.TrimSpace(lines[j]), ",") && j+1 < len(lines) {
				j++
				for _, c := range strings.Split(strings.TrimSpace(lines[j]), ",") {
					if c = strings.TrimSpace(c); c != "" {
						cols = append(cols, c)
					}
				}
			}
			header = j + 1
			break
		}
	}
	if header < 0 || header >= len(lines) || len(cols) == 0 {
		return nil
	}

	// Column start offsets from the header row. Labels can be truncated in
	// the header (narrow terminals); search for the longest prefix present.
	hdr := lines[header]
	starts := make([]int, 0, len(cols))
	pos := 0
	for _, c := range cols {
		idx := -1
		for l := len(c); l >= 1 && idx < 0; l-- {
			idx = indexFrom(hdr, c[:l], pos)
		}
		if idx < 0 {
			return nil
		}
		starts = append(starts, idx)
		pos = idx + 1
	}

	var recs []Record
	comment := ""
	for _, row := range lines[header+1:] {
		t := strings.TrimSpace(row)
		if t == "" {
			continue
		}
		if rest, ok := strings.CutPrefix(t, ";;;"); ok {
			comment = strings.TrimSpace(rest)
			continue
		}
		rec := Record{Props: map[string]string{}}

		// Primary strategy: columns are separated by 2+ spaces, while
		// values contain at most single spaces (RouterOS groups digits
		// with single spaces: "178 681"). The item number and flag
		// letters lead the row; with narrow flag columns they merge into
		// the first column's field ("2 X forward").
		fields := colSplitRE.Split(strings.TrimSpace(row), -1)
		if len(fields) == len(cols)+1 {
			// Head is its own field: number and/or flags.
			head := strings.Fields(fields[0])
			if len(head) > 0 && digitsRE.MatchString(head[0]) {
				rec.ID = head[0]
				head = head[1:]
			}
			rec.Flags = strings.Join(head, "")
			fields = fields[1:]
		} else if len(fields) == len(cols) {
			// Head merged into the first column's field; peel number and
			// flag groups off its front, the rest is the column value.
			head := strings.Fields(fields[0])
			if len(head) > 1 && digitsRE.MatchString(head[0]) {
				rec.ID = head[0]
				head = head[1:]
			}
			for len(head) > 1 && tableFlagRE.MatchString(head[0]) {
				rec.Flags += head[0]
				head = head[1:]
			}
			fields[0] = strings.Join(head, " ")
		}
		if len(fields) == len(cols) {
			for i, c := range cols {
				rec.Props[strings.ToLower(c)] = fields[i]
			}
		} else {
			// Fallback: positional slicing under the header labels, for
			// rows with empty columns. Right-aligned values may start
			// left of the label; extend each slice leftward over
			// non-space characters.
			for i, c := range cols {
				end := len(row)
				if i+1 < len(starts) {
					end = starts[i+1]
				}
				from := starts[i]
				for from > 0 && from-1 < len(row) && row[from-1] != ' ' {
					from--
				}
				rec.Props[strings.ToLower(c)] = strings.TrimSpace(slice(row, from, end))
			}
		}
		if comment != "" {
			rec.Props["comment"] = comment
			comment = ""
		}
		recs = append(recs, rec)
	}
	return recs
}

var (
	colSplitRE = regexp.MustCompile(`\s{2,}`)
	// Flag groups peeled off a merged first column stay short; longer
	// letter runs ("forward", "ether1") are column values, not flags.
	tableFlagRE = regexp.MustCompile(`^[A-Za-z*]{1,4}$`)
)

func indexFrom(s, sub string, from int) int {
	if from >= len(s) {
		return -1
	}
	if i := strings.Index(s[from:], sub); i >= 0 {
		return from + i
	}
	return -1
}

func slice(s string, from, to int) string {
	if from > len(s) {
		return ""
	}
	if to > len(s) {
		to = len(s)
	}
	return s[from:to]
}
