package webui

import "strings"

// Syntax highlighting for the config text the UI shows: change scripts, the
// current state of the sections a change touches, and generated client
// configs. Done here rather than in the browser for the same reason the diff
// is (see diffview.go): a highlighter is a parser, and a parser that runs on
// the operator's config is one more thing that could mangle what they are
// about to apply. The output is a fixed enum of classes — never user input —
// and the text still goes through html/template's escaping like any other
// pipeline value, so a config containing "<script>" stays inert.

// synToken is one classified run of characters. An empty Class is plain text
// (whitespace, punctuation, anything unrecognized) and renders unstyled.
type synToken struct {
	Class string // cmd | path | prop | val | str | comment | section | ""
	Text  string
}

// rosCommands are the RouterOS words that act, as opposed to naming or
// valuing something. Same set the change engine validates against
// (jobs/change.go), so the UI colors exactly the words the engine will accept.
var rosCommands = map[string]bool{
	"add": true, "set": true, "remove": true, "enable": true, "disable": true,
	"move": true, "comment": true, "unset": true, "print": true,
}

// highlight tokenizes RouterOS config/script text. It is deliberately a
// lexer, not a parser: it never has to be *right* about the config's meaning,
// only consistent about what a word looks like, so an unusual line degrades to
// plain text instead of to a wrong color.
func highlight(text string) []synToken {
	// Keep CRLF from being split across spans, where HTML turns it into two breaks.
	text = strings.ReplaceAll(text, "\r\n", "\n")
	var out []synToken
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		out = append(out, highlightLine(line)...)
		if i < len(lines)-1 {
			out = append(out, synToken{Text: "\n"})
		}
	}
	return out
}

func highlightLine(line string) []synToken {
	trimmed := strings.TrimSpace(line)
	switch {
	case trimmed == "":
		return []synToken{{Text: line}}
	// A whole-line comment (RouterOS uses #; the WireGuard client config too).
	case strings.HasPrefix(trimmed, "#"):
		return []synToken{{Class: "comment", Text: line}}
	// [Interface] / [Peer]: the generated WireGuard client config is INI, not
	// RouterOS, but it is config the operator reads in the same pane.
	case strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]"):
		return []synToken{{Class: "section", Text: line}}
	}

	var out []synToken
	rest := line
	// Leading indentation stays plain.
	if n := len(rest) - len(strings.TrimLeft(rest, " \t")); n > 0 {
		out = append(out, synToken{Text: rest[:n]})
		rest = rest[n:]
	}
	// A leading /path — either a section header on its own line
	// ("/ip firewall filter") or an inline command ("/system/ntp/client/set").
	if strings.HasPrefix(rest, "/") {
		end := strings.IndexAny(rest, " \t")
		if end == -1 {
			out = append(out, synToken{Class: "path", Text: rest})
			return out
		}
		// A space-separated path ("/ip firewall filter") runs until the first
		// word that is a command or carries an '=' — those start the arguments.
		fields := strings.Fields(rest)
		pathEnd := len(fields[0])
		for _, f := range fields[1:] {
			if rosCommands[f] || strings.Contains(f, "=") || strings.HasPrefix(f, "[") {
				break
			}
			idx := strings.Index(rest[pathEnd:], f)
			if idx < 0 {
				break
			}
			pathEnd += idx + len(f)
		}
		out = append(out, synToken{Class: "path", Text: rest[:pathEnd]})
		rest = rest[pathEnd:]
	}
	return append(out, highlightArgs(rest)...)
}

// highlightArgs classifies the argument tail of a line: commands, key=value
// pairs, and quoted strings.
func highlightArgs(s string) []synToken {
	var out []synToken
	for len(s) > 0 {
		// Whitespace and stray punctuation pass through as plain text.
		if n := len(s) - len(strings.TrimLeft(s, " \t")); n > 0 {
			out = append(out, synToken{Text: s[:n]})
			s = s[n:]
			continue
		}
		if s[0] == '"' {
			if end := indexQuoteEnd(s); end > 0 {
				out = append(out, synToken{Class: "str", Text: s[:end]})
				s = s[end:]
				continue
			}
			out = append(out, synToken{Class: "str", Text: s})
			return out
		}
		// One word, up to the next space — except a quoted value keeps its
		// spaces (comment="two words"), so a word containing an unterminated
		// quote swallows through the closing one.
		word, next := nextWord(s)
		out = append(out, classifyWord(word)...)
		s = next
	}
	return out
}

// nextWord splits off the next whitespace-delimited word, keeping a quoted
// value (key="a b") whole.
func nextWord(s string) (word, rest string) {
	inQuote := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"':
			inQuote = !inQuote
		case ' ', '\t':
			if !inQuote {
				return s[:i], s[i:]
			}
		}
	}
	return s, ""
}

// classifyWord colors one word: a command, a key=value pair, or plain text.
func classifyWord(w string) []synToken {
	if w == "" {
		return nil
	}
	if rosCommands[w] {
		return []synToken{{Class: "cmd", Text: w}}
	}
	eq := strings.Index(w, "=")
	if eq <= 0 {
		return []synToken{{Text: w}}
	}
	out := []synToken{
		{Class: "prop", Text: w[:eq]},
		{Text: "="},
	}
	val := w[eq+1:]
	if val == "" {
		return out
	}
	if strings.HasPrefix(val, `"`) {
		return append(out, synToken{Class: "str", Text: val})
	}
	return append(out, synToken{Class: "val", Text: val})
}

// indexQuoteEnd returns the index just past the closing quote of a string that
// starts at s[0], or -1 if it is unterminated.
func indexQuoteEnd(s string) int {
	for i := 1; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		if s[i] == '"' {
			return i + 1
		}
	}
	return -1
}
