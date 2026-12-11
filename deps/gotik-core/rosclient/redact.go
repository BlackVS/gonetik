package rosclient

import (
	"sort"
	"strings"

	"github.com/BlackVS/gonetik/deps/gotik-core/rosparse"
)

// RedactCommand masks the remainder of a decoded level after a sensitive key=
// or an opaque positional quote. Bytes outside masked spans remain unchanged.
// Consumers that put a command into an error message, a job result or any
// other durable text should pass it through here first; the client does so
// for its own command log.
func RedactCommand(cmd string) string { return redactCommand(cmd) }

// redactCommand hides everything after a sensitive assignment at its decoded
// level. Quoted named arguments are decoded recursively; positional quotes
// are opaque. No expression or whitespace is trusted to end a credential.
//
// A quoted value is a RouterOS string, encoded once per level of nesting:
// roscmd.Quote turns `"` into `\"`, and quoting that again turns it into
// `\\\"`. Matching a fixed pattern against still-encoded text cannot tell a
// quote that ends a value from one escaped inside it, so the scanner decodes
// one level at a time — keeping, for every decoded byte, the index of the
// original byte it came from — and masks by ORIGINAL span. Nothing is ever
// re-encoded: every byte outside a masked value is logged exactly as it was
// sent.
//
// Over-redaction is accepted: even an empty-looking password value and the
// commands after it are hidden. A log line never needs what follows password=.
func redactCommand(cmd string) string {
	var spans [][2]int
	starts, ends := identity(len(cmd))
	scanArgs(cmd, starts, ends, &spans)
	if len(spans) == 0 {
		return cmd
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i][0] < spans[j][0] })
	var b strings.Builder
	last := 0
	for _, sp := range spans {
		if sp[0] < last { // nested inside an already-masked value
			continue
		}
		b.WriteString(cmd[last:sp[0]])
		b.WriteString(rosparse.Redacted)
		last = sp[1]
	}
	b.WriteString(cmd[last:])
	return b.String()
}

// identity is the position map of an undecoded string: byte i came from
// original bytes [i, i+1).
func identity(n int) (starts, ends []int) {
	starts, ends = make([]int, n), make([]int, n)
	for i := range starts {
		starts[i], ends[i] = i, i+1
	}
	return starts, ends
}

// scanArgs finds key=value arguments in text (decoded to this level) and
// records the original span of every sensitive value. starts[k] and ends[k]
// bound the original bytes text[k] was decoded from — one byte, or a
// backslash and the byte it escapes. A quoted non-sensitive value is decoded
// one level further and scanned in turn.
//
// It reports whether the text ended right after a sensitive key=: the quote
// that the caller took for the value's closer is then that secret's opener.
func scanArgs(text string, starts, ends []int, spans *[][2]int) bool {
	i := 0
	for i < len(text) {
		// A positional string may itself be executable script. Without an
		// argument boundary its quoting depth is unknown; hide the rest of
		// this level rather than interpret its contents as plain arguments.
		if text[i] == '"' {
			*spans = append(*spans, [2]int{starts[i], ends[len(text)-1]})
			return false
		}
		// Any key-shaped run followed by '=' is a key, wherever it sits: a
		// separator requirement would only ever mask LESS ("pw:password=x"
		// inside a string, "[find password=x]"), and less can be a credential.
		j := i
		for j < len(text) && isKeyByte(text[j]) {
			j++
		}
		if j == i {
			i++
			continue
		}
		if j >= len(text) || text[j] != '=' {
			// No suffix of this run is a key either: they all end at text[j].
			i = j
			continue
		}
		key := text[i:j]
		sensitive := rosparse.IsSensitiveKey(key)
		vStart := j + 1
		if vStart >= len(text) {
			return sensitive
		}
		if sensitive {
			// Values can be expressions or contain whitespace. Without a full
			// parser no later byte is a reliable end of the credential.
			*spans = append(*spans, [2]int{starts[vStart], ends[len(text)-1]})
			return false
		}
		if text[vStart] != '"' {
			// A bare value of a non-secret key needs no boundary: the scanner
			// just keeps walking through it, so a key=value written inside it
			// (comment=password=x, with no quotes) is found like any other.
			i = vStart
			continue
		}
		closeQ := closingQuote(text, vStart)
		if closeQ < 0 {
			i = vStart + 1
			continue
		}
		if closeQ > vStart+1 {
			inner, iStarts, iEnds := decodeLevel(text[vStart+1:closeQ], starts[vStart+1:closeQ], ends[vStart+1:closeQ])
			if scanArgs(inner, iStarts, iEnds, spans) {
				// The string ended in a sensitive key=, so the quote taken
				// for its closer is that secret's opener (`"comment=" ;
				// … password="x"`): same rule as an unpaired opener — mask
				// from it to the end of this level and stop.
				*spans = append(*spans, [2]int{starts[closeQ], ends[len(text)-1]})
				return false
			}
		}
		// Text glued to a non-sensitive value can contain another assignment.
		i = closeQ + 1
	}
	return false
}

// closingQuote returns the index of the quote that closes the string opening
// at text[open], honouring backslash escapes, or -1 if there is none.
func closingQuote(text string, open int) int {
	for k := open + 1; k < len(text); k++ {
		switch text[k] {
		case '\\':
			k++ // whatever follows is escaped
		case '"':
			return k
		}
	}
	return -1
}

// decodeLevel removes one level of RouterOS string escaping. It returns the
// decoded text and, for each decoded byte, the ORIGINAL span it came from —
// the byte alone, or the backslash and the byte together, so a mask that
// starts on an escaped quote covers its backslash.
//
// Decode constant escapes to their meaning so encoded key bytes and
// separators before an assignment cannot hide its sensitive key.
func decodeLevel(s string, starts, ends []int) (string, []int, []int) {
	out := make([]byte, 0, len(s))
	oStarts := make([]int, 0, len(s))
	oEnds := make([]int, 0, len(s))
	for k := 0; k < len(s); k++ {
		from := starts[k]
		c := s[k]
		if c == '\\' && k+1 < len(s) {
			if d, ok := letterEscape(s[k+1]); ok {
				// \n, \t, \a, \_ …: the manual's constant escapes come before
				// hex, so \ab is BEL then b, not the byte 0xAB.
				k++
				c = d
			} else if hi, lo, ok := hexPair(s, k+1); ok {
				// \XX: the byte with that hexadecimal value — \22 is a quote.
				// Capitals only, as the manual specifies.
				k += 2
				c = hi<<4 | lo
			} else {
				k++
				c = s[k] // \", \\, \$, \?: the byte itself
			}
		}
		out = append(out, c)
		oStarts = append(oStarts, from)
		oEnds = append(oEnds, ends[k])
	}
	return string(out), oStarts, oEnds
}

// hexPair reads two hexadecimal digits at s[i], s[i+1].
func hexPair(s string, i int) (hi, lo byte, ok bool) {
	if i+1 >= len(s) {
		return 0, 0, false
	}
	hi, ok1 := hexVal(s[i])
	lo, ok2 := hexVal(s[i+1])
	return hi, lo, ok1 && ok2
}

func hexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// letterEscape gives the byte a RouterOS constant escape stands for.
func letterEscape(c byte) (byte, bool) {
	switch c {
	case 'n':
		return '\n', true
	case 'r':
		return '\r', true
	case 't':
		return '\t', true
	case 'v':
		return '\v', true
	case 'f':
		return '\f', true
	case 'a':
		return '\a', true
	case 'b':
		return '\b', true
	case '_':
		return ' ', true
	}
	return 0, false
}

func isKeyByte(c byte) bool {
	return c == '-' || c == '.' || (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}
