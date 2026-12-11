// Package rosexport inspects RouterOS export text before callers discard comments.
package rosexport

import "strings"

// HasError detects diagnostic comments without mistaking wrapped string content
// for comments. Quotes and backslashes in comments do not affect later lines.
func HasError(raw string) bool {
	text := strings.ReplaceAll(strings.ReplaceAll(raw, "\r\n", "\n"), "\r", "\n")
	quoted := false
	for _, line := range strings.Split(text, "\n") {
		if !quoted && strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "#error") {
			return true
		}
		for i := 0; i < len(line); i++ {
			switch line[i] {
			case '\\':
				// In a string this escapes the next character, or joins the
				// next physical line when the backslash ends this one.
				i++
			case '"':
				quoted = !quoted
			case '#':
				if !quoted {
					i = len(line)
				}
			}
		}
	}
	return false
}
