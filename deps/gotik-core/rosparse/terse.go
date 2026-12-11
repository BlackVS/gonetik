package rosparse

import (
	"regexp"
	"strings"
)

// Record is one item parsed from RouterOS list output (`print terse` or
// `print as-value`).
type Record struct {
	ID    string            // item number (terse) or ".id" (*N, as-value); "" for unnumbered dynamic entries
	Flags string            // concatenated flag letters as printed, e.g. "DAc", "X", "*"
	Props map[string]string // property values, verbatim
}

// HasFlag reports whether the record carries the given flag letter.
// Flag letters are case-sensitive (RouterOS uses e.g. both "S" and "s").
func (r Record) HasFlag(f rune) bool { return strings.ContainsRune(r.Flags, f) }

var (
	// A token that starts a new key=value pair. RouterOS property names are
	// lowercase, but as-value keys may start with '.' (".id", ".nextid").
	terseKeyRE = regexp.MustCompile(`^\.?[a-zA-Z][a-zA-Z0-9.-]*=`)
	// A token that can be a flag group in the line's head, e.g. "R", "DAc",
	// "*" (system default), "Xs".
	terseFlagRE = regexp.MustCompile(`^[A-Za-z*]{1,8}$`)
	digitsRE    = regexp.MustCompile(`^[0-9]+$`)
)

// freeTextKeys are properties whose values are free text; while one of these
// is the last key seen, bare words are treated as value continuation rather
// than bare flags ("comment=test blackhole" must not set blackhole=true).
var freeTextKeys = map[string]bool{"comment": true, "message": true}

// ParseTerse parses `print terse` output: one record per line as
//
//	<number> <flags> key=value key=value ...
//
// The number and flags are both optional (dynamic routes print neither a
// number nor stable flags column). Values are unquoted and may contain
// spaces; a token without '=' continues the previous value. bareFlags names
// properties that RouterOS prints as bare words (no '='), e.g. "blackhole"
// in /ip route — they are recorded with the value "true".
//
// An empty output parses to an empty (nil) slice: a valid empty list, never
// an error.
func ParseTerse(out string, bareFlags ...string) []Record {
	bare := make(map[string]bool, len(bareFlags))
	for _, b := range bareFlags {
		bare[b] = true
	}

	var recs []Record
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		rec := Record{Props: map[string]string{}}
		lastKey := ""
		head := true // still before the first key=value pair
		for _, tok := range strings.Fields(line) {
			switch {
			case terseKeyRE.MatchString(tok):
				head = false
				k, v, _ := strings.Cut(tok, "=")
				rec.Props[k] = v
				lastKey = k
			case !head && bare[tok] && !freeTextKeys[lastKey]:
				rec.Props[tok] = "true"
				lastKey = ""
			case head && rec.ID == "" && rec.Flags == "" && digitsRE.MatchString(tok):
				rec.ID = tok
			case head && terseFlagRE.MatchString(tok):
				rec.Flags += tok
			case lastKey != "":
				rec.Props[lastKey] += " " + tok
			}
		}
		if rec.ID == "" && rec.Flags == "" && len(rec.Props) == 0 {
			continue
		}
		recs = append(recs, rec)
	}
	return recs
}

// ParseAsValue parses `:put [... print as-value]` output: key=value pairs
// separated by ';', with a repeated ".id" key starting a new record. A ';'
// inside a value (no '=' in the segment, or a segment that does not start
// with a property name) is folded back into the previous value.
func ParseAsValue(out string) []Record {
	out = strings.TrimSpace(out)
	if out == "" {
		return nil
	}
	var recs []Record
	var cur *Record
	lastKey := ""
	flush := func() {
		if cur != nil && len(cur.Props) > 0 {
			recs = append(recs, *cur)
		}
		cur = nil
	}
	for _, seg := range strings.Split(out, ";") {
		k, v, ok := strings.Cut(seg, "=")
		if !ok || !terseKeyRE.MatchString(k+"=") {
			if cur != nil && lastKey != "" {
				cur.Props[lastKey] += ";" + seg
			}
			continue
		}
		if k == ".id" {
			flush()
			cur = &Record{ID: v, Props: map[string]string{}}
			lastKey = ""
			continue
		}
		if cur == nil {
			cur = &Record{Props: map[string]string{}}
		}
		cur.Props[k] = v
		lastKey = k
	}
	flush()
	return recs
}
