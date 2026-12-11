// Package roscmd builds RouterOS CLI command lines from typed parts.
// Values are never concatenated into commands: every property value passes
// through Quote, and paths/verbs/keys are validated against strict allowlists
// so tool arguments cannot inject additional commands.
package roscmd

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

var (
	pathRE = regexp.MustCompile(`^(/[a-z][a-z0-9-]*)+$`)
	verbRE = regexp.MustCompile(`^[a-z][a-z-]*$`)
	keyRE  = regexp.MustCompile(`^\.?[a-z][a-z0-9.-]*$`)
	refRE  = regexp.MustCompile(`^\*[0-9A-Fa-f]+$`)
)

// Command is one RouterOS CLI invocation.
type Command struct {
	Path string            // menu path, e.g. "/ping" or "/ip/firewall/filter"
	Verb string            // optional, e.g. "print", "add", "set", "remove"
	Ref  string            // optional item reference for set/remove, e.g. "*1A"
	Args map[string]string // property values, quoted on render
	Bare []string          // bare-word parameters, e.g. "terse", "once"
}

// Render produces the wire-format command line, validating every part.
// Args are emitted in sorted key order so output is deterministic.
func (c Command) Render() (string, error) {
	if !pathRE.MatchString(c.Path) {
		return "", fmt.Errorf("roscmd: invalid path %q", c.Path)
	}
	var parts []string
	parts = append(parts, c.Path)
	if c.Verb != "" {
		if !verbRE.MatchString(c.Verb) {
			return "", fmt.Errorf("roscmd: invalid verb %q", c.Verb)
		}
		parts = append(parts, c.Verb)
	}
	if c.Ref != "" {
		if !refRE.MatchString(c.Ref) {
			return "", fmt.Errorf("roscmd: invalid item reference %q", c.Ref)
		}
		parts = append(parts, c.Ref)
	}
	keys := make([]string, 0, len(c.Args))
	for k := range c.Args {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !keyRE.MatchString(k) {
			return "", fmt.Errorf("roscmd: invalid property name %q", k)
		}
		q, err := Quote(c.Args[k])
		if err != nil {
			return "", fmt.Errorf("roscmd: property %s: %w", k, err)
		}
		parts = append(parts, k+"="+q)
	}
	for _, w := range c.Bare {
		if !verbRE.MatchString(w) {
			return "", fmt.Errorf("roscmd: invalid bare word %q", w)
		}
		parts = append(parts, w)
	}
	return strings.Join(parts, " "), nil
}

// ValidatePath checks a menu path against the allowlist grammar.
func ValidatePath(path string) error {
	if !pathRE.MatchString(path) {
		return fmt.Errorf("roscmd: invalid path %q", path)
	}
	return nil
}

// ValidateKey checks a property name (e.g. "vlan-id", ".id").
func ValidateKey(k string) error {
	if !keyRE.MatchString(k) {
		return fmt.Errorf("roscmd: invalid property name %q", k)
	}
	return nil
}

// ValidateWord checks a bare parameter word (e.g. "terse", "stats").
func ValidateWord(w string) error {
	if !verbRE.MatchString(w) {
		return fmt.Errorf("roscmd: invalid bare word %q", w)
	}
	return nil
}

// Quote wraps a value in RouterOS double quotes, escaping the characters the
// RouterOS parser treats specially inside quotes (\, ", and $ for variable
// substitution). Control characters (including newlines, which would end the
// command) are rejected outright.
func Quote(v string) (string, error) {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("control character %q not allowed in value", r)
		}
		switch r {
		case '"', '\\', '$':
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	b.WriteByte('"')
	return b.String(), nil
}
