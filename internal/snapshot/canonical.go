// Package snapshot turns RouterOS /export text into a canonical form whose
// hash is stable across exports of an unchanged router. RouterOS is
// nondeterministic in two ways that break naive text diffing: entries within
// a section can print in a different order, and key=value arguments within a
// single command can print in a different order. Canonicalization therefore
// works on parsed structure, never on raw token order:
//
//  1. header comment lines (timestamp, software id, model, serial) dropped
//  2. "\"-wrapped physical lines re-joined into logical lines
//  3. each command parsed into {verb, ref tokens, properties}
//  4. properties re-emitted sorted by key — always
//  5. entries sorted within every section EXCEPT the order-sensitive paths
//     (firewall chains, queues, routing rules), where position is semantics
//  6. sections emitted sorted by path
package snapshot

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
)

// Sections indexes a canonical export by "/section path" -> section body
// (the lines under that path, newline-joined). Shared by the change engine's
// preview (current state of affected sections) and the config-audit rules.
func Sections(canon string) map[string]string {
	out := map[string]string{}
	var cur string
	var body []string
	flush := func() {
		if cur != "" {
			out[cur] = strings.Join(body, "\n")
		}
	}
	for _, line := range strings.Split(canon, "\n") {
		if strings.HasPrefix(line, "/") {
			flush()
			cur = line
			body = nil
			continue
		}
		body = append(body, line)
	}
	flush()
	return out
}

// orderSensitive lists section-path prefixes where entry order carries
// meaning and must be preserved verbatim. Extend via Canonicalizer.ExtraOrderSensitive.
var orderSensitive = []string{
	"/ip firewall filter",
	"/ip firewall nat",
	"/ip firewall mangle",
	"/ip firewall raw",
	"/ipv6 firewall filter",
	"/ipv6 firewall nat",
	"/ipv6 firewall mangle",
	"/ipv6 firewall raw",
	"/queue simple",
	"/queue tree",
	"/routing rule",
	"/interface bridge filter",
	"/interface bridge nat",
}

// Canonicalizer holds per-install tuning; the zero value uses the defaults.
type Canonicalizer struct {
	// ExtraOrderSensitive adds section-path prefixes to the built-in list.
	ExtraOrderSensitive []string
}

// Section is one configuration menu in an export.
type Section struct {
	Path    string
	Entries []Entry
}

// Entry is one parsed command line.
type Entry struct {
	Verb  string   // add | set | ...
	Ref   []string // positional tokens before the first key=value (e.g. "0", "[ find default=yes ]")
	Props []Prop   // sorted by key
}

// Prop is one key=value argument; flags without a value have Value == "" and
// HasValue == false.
type Prop struct {
	Key      string
	Value    string
	HasValue bool
}

// Export is the parsed, canonical-ordered form of one /export.
type Export struct {
	Sections []Section
}

// Canonicalize parses raw /export output into its canonical form.
func (c Canonicalizer) Canonicalize(raw string) *Export {
	lines := joinContinuations(stripHeader(raw))

	var (
		out     Export
		current *Section
	)
	flush := func() {
		if current != nil {
			out.Sections = append(out.Sections, *current)
			current = nil
		}
	}
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		switch {
		case trimmed == "" || strings.HasPrefix(trimmed, "#"):
			continue
		case strings.HasPrefix(trimmed, "/"):
			flush()
			current = &Section{Path: trimmed}
		default:
			if current == nil {
				// Global commands before the first menu line (rare) live in
				// an unnamed section so nothing is silently dropped.
				current = &Section{Path: ""}
			}
			current.Entries = append(current.Entries, parseEntry(trimmed))
		}
	}
	flush()

	for i := range out.Sections {
		if !c.isOrderSensitive(out.Sections[i].Path) {
			sortEntries(out.Sections[i].Entries)
		}
	}
	sort.SliceStable(out.Sections, func(i, j int) bool {
		return out.Sections[i].Path < out.Sections[j].Path
	})
	return &out
}

// Text renders the canonical form; two exports of the same router state
// yield byte-identical output.
func (e *Export) Text() string {
	var b strings.Builder
	for _, s := range e.Sections {
		if s.Path != "" {
			b.WriteString(s.Path)
			b.WriteByte('\n')
		}
		for _, en := range s.Entries {
			b.WriteString(en.String())
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// Hash is the change-detection key: sha256 of the canonical text.
func (e *Export) Hash() string {
	sum := sha256.Sum256([]byte(e.Text()))
	return hex.EncodeToString(sum[:])
}

// String renders one entry with properties in canonical (sorted) order.
func (en Entry) String() string {
	parts := append([]string{en.Verb}, en.Ref...)
	for _, p := range en.Props {
		if p.HasValue {
			parts = append(parts, p.Key+"="+p.Value)
		} else {
			parts = append(parts, p.Key)
		}
	}
	return strings.Join(parts, " ")
}

// sortEntries orders entries by their canonical rendering — stable across
// export-order shuffles in sections where order carries no meaning.
func sortEntries(es []Entry) {
	sort.SliceStable(es, func(i, j int) bool { return es[i].String() < es[j].String() })
}

func (c Canonicalizer) isOrderSensitive(path string) bool {
	for _, p := range orderSensitive {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	for _, p := range c.ExtraOrderSensitive {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

// stripHeader drops the export banner: leading comment lines like
// "# 2026-07-05 12:00:00 by RouterOS 7.23" / "# software id = ..." /
// "# model = ..." / "# serial number = ...". They change between exports
// without any configuration change.
func stripHeader(raw string) []string {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	i := 0
	for i < len(lines) && (strings.TrimSpace(lines[i]) == "" || strings.HasPrefix(strings.TrimSpace(lines[i]), "#")) {
		i++
	}
	return lines[i:]
}

// joinContinuations merges RouterOS's wrapped lines: a trailing "\" continues
// on the next line (printed with leading indentation).
func joinContinuations(lines []string) []string {
	var out []string
	var cur strings.Builder
	open := false
	for _, l := range lines {
		s := l
		if open {
			s = strings.TrimLeft(s, " \t")
		}
		if strings.HasSuffix(strings.TrimRight(s, " "), "\\") {
			t := strings.TrimRight(s, " ")
			cur.WriteString(strings.TrimSuffix(t, "\\"))
			open = true
			continue
		}
		cur.WriteString(s)
		out = append(out, cur.String())
		cur.Reset()
		open = false
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

// parseEntry splits one logical command line into verb, positional ref
// tokens, and sorted properties.
func parseEntry(line string) Entry {
	tokens := tokenize(line)
	if len(tokens) == 0 {
		return Entry{}
	}
	en := Entry{Verb: tokens[0]}
	rest := tokens[1:]

	// Everything before the first key=value token is positional (numeric
	// refs, item names, "[ find ... ]" selectors).
	i := 0
	for i < len(rest) && !isProp(rest[i]) {
		en.Ref = append(en.Ref, rest[i])
		i++
	}
	for _, t := range rest[i:] {
		if k, v, ok := strings.Cut(t, "="); ok {
			en.Props = append(en.Props, Prop{Key: k, Value: v, HasValue: true})
		} else {
			en.Props = append(en.Props, Prop{Key: t})
		}
	}
	sort.SliceStable(en.Props, func(a, b int) bool { return en.Props[a].Key < en.Props[b].Key })
	return en
}

// isProp reports whether a token is key=value or a bare flag (letters and
// dashes, e.g. "disabled" in some verbs). Positional refs are numbers,
// names, or bracket selectors; a bare word after a property never occurs in
// export output, so "first non-ref token" is a safe boundary.
func isProp(tok string) bool {
	if strings.HasPrefix(tok, "[") {
		return false
	}
	k, _, ok := strings.Cut(tok, "=")
	return ok && k != "" && !strings.ContainsAny(k, "[]\"")
}

// tokenize splits on spaces, honoring double quotes with backslash escapes
// and keeping "[ ... ]" selector groups as single tokens.
func tokenize(line string) []string {
	var (
		out     []string
		cur     strings.Builder
		inQuote bool
		depth   int
	)
	flushTok := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	for i := 0; i < len(line); i++ {
		ch := line[i]
		switch {
		case inQuote:
			cur.WriteByte(ch)
			if ch == '\\' && i+1 < len(line) {
				i++
				cur.WriteByte(line[i])
			} else if ch == '"' {
				inQuote = false
			}
		case ch == '"':
			cur.WriteByte(ch)
			inQuote = true
		case ch == '[':
			depth++
			cur.WriteByte(ch)
		case ch == ']':
			depth--
			cur.WriteByte(ch)
		case ch == ' ' && depth == 0:
			flushTok()
		default:
			cur.WriteByte(ch)
		}
	}
	flushTok()
	return out
}
