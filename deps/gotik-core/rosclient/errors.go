package rosclient

import (
	"regexp"
	"strings"
)

// RouterError is an error reported by the RouterOS CLI itself, as opposed to
// an SSH transport failure. Callers can distinguish the two with errors.As.
type RouterError struct {
	Msg string
}

func (e *RouterError) Error() string { return "routeros: " + e.Msg }

// The RouterOS CLI error grammar. Matching is line-anchored:
// only lines that *are* errors count — item data containing these words does
// not. Empty output is success (an empty print is a valid empty list).
var routerErrorRE = regexp.MustCompile(`(?m)^\s*(` +
	`failure: .+` +
	`|bad command name .+` +
	`|syntax error .*` +
	`|expected end of command .*` +
	`|input does not match any value of .+` +
	`|invalid value .+` +
	`|ambiguous value of .+` +
	`|no such item\b.*` +
	`)\s*$`)

// CheckOutput scans CLI output for RouterOS errors.
func CheckOutput(out string) error {
	if m := routerErrorRE.FindStringSubmatch(out); m != nil {
		return &RouterError{Msg: strings.TrimSpace(m[1])}
	}
	return nil
}
