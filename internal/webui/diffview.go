package webui

import (
	"strings"

	"github.com/BlackVS/gonetik/internal/snapshot"
)

// diffLine is one classified line of a rendered diff. Class is a server-side
// enum mapped to a d-* CSS class — never user input — and Mark/Text are escaped
// by html/template like any other pipeline output.
//
// Mark (the +/- gutter) is kept separate from Text so the two can be colored
// independently: the marker carries the signal and the config text stays
// readable. Coloring whole lines turns a long export into two walls of red and
// green, at which point the color has stopped distinguishing anything.
type diffLine struct {
	Class string // path | add | del | hunk | ctx
	Mark  string // "+" | "-" | "" — the gutter, rendered in the line's color
	Text  string // the config text, without the marker
	// Tokens is Text run through the config lexer (syntax.go), so a diff reads
	// with the same syntax colors as the config views. This only became possible
	// once the add/remove signal moved OFF the text and onto the gutter and the
	// row wash: while colour meant "added", a line could not also use colour to
	// mean "this is a property name". Nil for the path and hunk headers, which
	// are diff furniture, not config.
	Tokens []diffToken
}

type diffToken struct {
	synToken
	Changed bool
}

// diffLines classifies a structural diff for colorized rendering, mirroring
// snapshot.Render's ordering so the UI and the CLI agree on what a diff says.
func diffLines(diffs []snapshot.SectionDiff) []diffLine {
	var out []diffLine
	for _, d := range diffs {
		out = append(out, diffLine{Class: "path", Text: d.Path})
		if d.Unified != "" {
			out = classifyUnified(d.Unified, out)
			continue
		}
		for _, l := range d.Removed {
			out = append(out, configLine("del", "-", l))
		}
		for _, l := range d.Added {
			out = append(out, configLine("add", "+", l))
		}
	}
	return out
}

// configLine builds one diff line whose text is real device config, and so gets
// the syntax lexer run over it.
func configLine(class, mark, text string) diffLine {
	line := diffLine{Class: class, Mark: mark, Text: text}
	for _, token := range highlight(text) {
		line.Tokens = append(line.Tokens, diffToken{synToken: token})
	}
	return line
}

// classifyUnified appends go-udiff unified-format lines to out. The ---/+++
// file headers are dropped: they always read "old"/"new" and say nothing the
// page heading doesn't.
func classifyUnified(unified string, out []diffLine) []diffLine {
	// Normalize before splitting so CR does not become a second HTML line break.
	unified = strings.ReplaceAll(unified, "\r\n", "\n")
	// Inside a hunk, even an exact copy of the header pair is config text.
	unified = strings.TrimPrefix(unified, "--- old\n+++ new\n")
	for l := range strings.SplitSeq(strings.TrimSuffix(unified, "\n"), "\n") {
		switch {
		case strings.HasPrefix(l, "@@"):
			out = append(out, diffLine{Class: "hunk", Text: l})
		case strings.HasPrefix(l, "+"):
			out = append(out, configLine("add", "+", l[1:]))
		case strings.HasPrefix(l, "-"):
			out = append(out, configLine("del", "-", l[1:]))
		default:
			// Unified context lines carry a leading space; drop it so context
			// and changed lines align under the same gutter.
			out = append(out, configLine("ctx", "", strings.TrimPrefix(l, " ")))
		}
	}
	return out
}
