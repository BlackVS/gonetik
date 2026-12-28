package webui

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/aymanbagabas/go-udiff"
	"github.com/aymanbagabas/go-udiff/lcs"
)

type diffRange struct{ start, end int }

// Fragment emphasis is a display aid, not a second semantic comparison. Pair
// equal-sized local replacement blocks in order; ambiguous or large blocks
// retain the ordinary whole-line treatment. Never move, omit or rewrite rows.
func highlightDiffFragments(lines []diffLine) {
	budget := 2048
	for start := 0; start < len(lines) && budget > 0; {
		if lines[start].Class != "add" && lines[start].Class != "del" {
			start++
			continue
		}
		end := start
		for end < len(lines) && (lines[end].Class == "add" || lines[end].Class == "del") {
			end++
		}
		// Only unordered sections put changes directly after the path.
		// Their two independently sorted lists give no positional pairing.
		unordered := start > 0 && lines[start-1].Class == "path"
		if end-start <= 128 && (!unordered || end-start == 2) {
			var removed, added []int
			for i := start; i < end; i++ {
				if lines[i].Class == "del" {
					removed = append(removed, i)
				} else {
					added = append(added, i)
				}
			}
			if len(removed) == len(added) {
				for i, old := range removed {
					if budget == 0 {
						break
					}
					budget--
					markDiffPair(&lines[old], &lines[added[i]])
				}
			}
		}
		start = end
	}
}

func markDiffPair(old, next *diffLine) {
	if len(old.Text) > 4096 || len(next.Text) > 4096 || !utf8.ValidString(old.Text) || !utf8.ValidString(next.Text) {
		return
	}
	edits := udiff.Strings(old.Text, next.Text)
	removed, inserted := 0, 0
	for _, e := range edits {
		removed += utf8.RuneCountInString(old.Text[e.Start:e.End])
		inserted += utf8.RuneCountInString(e.New)
	}
	oldSize, newSize := utf8.RuneCountInString(old.Text), utf8.RuneCountInString(next.Text)
	common := oldSize - removed
	// A shared command prefix alone is not a useful replacement match. Require
	// at least half of each line and four characters to remain unchanged.
	if common < 4 || common*2 < oldSize || (newSize-inserted)*2 < newSize {
		return
	}
	before, oldOffsets := diffWords(old.Text)
	after, newOffsets := diffWords(next.Text)
	var oldRanges, newRanges []diffRange
	for _, edit := range lcs.DiffLines(before, after) {
		oldRanges = appendDiffWords(oldRanges, before, oldOffsets, edit.Start, edit.End)
		newRanges = appendDiffWords(newRanges, after, newOffsets, edit.ReplStart, edit.ReplEnd)
	}
	old.Tokens = markDiffTokens(old.Tokens, oldRanges)
	next.Tokens = markDiffTokens(next.Tokens, newRanges)
}

// Compare lexical units rather than expanding character edits: a moved policy
// entry must not steal matching characters from its unchanged neighbor. Leave
// separators out of alignment so commas cannot displace an unchanged word.
func diffWords(text string) ([]string, []int) {
	var words []string
	var offsets []int
	for pos := 0; pos < len(text); {
		start := pos
		ch, n := utf8.DecodeRuneInString(text[pos:])
		pos += n
		if diffWordRune(ch) {
			for pos < len(text) {
				ch, n = utf8.DecodeRuneInString(text[pos:])
				if !diffWordRune(ch) {
					break
				}
				pos += n
			}
		}
		first, _ := utf8.DecodeRuneInString(text[start:pos])
		if unicode.IsSpace(first) || strings.ContainsRune(`"'`, first) || first == ',' || first == '=' {
			continue
		}
		words = append(words, text[start:pos])
		offsets = append(offsets, start)
	}
	return words, offsets
}

func appendDiffWords(out []diffRange, words []string, offsets []int, start, end int) []diffRange {
	for i := start; i < end; i++ {
		out = append(out, diffRange{offsets[i], offsets[i] + len(words[i])})
	}
	return out
}

func diffWordRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r) ||
		r == '!' || r == '_' || r == '-' || r == '.' || r == ':' || r == '/'
}

func markDiffTokens(tokens []diffToken, ranges []diffRange) []diffToken {
	var out []diffToken
	offset, ri := 0, 0
	for _, token := range tokens {
		end := offset + len(token.Text)
		for pos := offset; pos < end; {
			for ri < len(ranges) && ranges[ri].end <= pos {
				ri++
			}
			stop, changed := end, false
			if ri < len(ranges) {
				if ranges[ri].start > pos {
					stop = min(stop, ranges[ri].start)
				} else {
					stop, changed = min(stop, ranges[ri].end), true
				}
			}
			out = append(out, diffToken{synToken: synToken{Class: token.Class, Text: token.Text[pos-offset : stop-offset]}, Changed: changed})
			pos = stop
		}
		offset = end
	}
	return out
}
