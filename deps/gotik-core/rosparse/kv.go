package rosparse

import (
	"regexp"
	"strings"
)

var kvLineRE = regexp.MustCompile(`^\s+([a-z][a-z0-9.-]*):(?:\s+(.*))?$`)

// ParseKV parses the aligned "key: value" output of settings menus and
// monitor commands (`/system resource print`, `/ip dns print`,
// `/interface ethernet monitor once`, ...). Values are trimmed of the
// column padding RouterOS adds. A continuation line (indented, no key) is
// appended to the previous key's value, comma-separated — that is how
// multi-valued settings like `servers:` print.
func ParseKV(out string) map[string]string {
	res := map[string]string{}
	last := ""
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r ")
		if line == "" {
			last = ""
			continue
		}
		if m := kvLineRE.FindStringSubmatch(line); m != nil {
			res[m[1]] = strings.TrimSpace(m[2])
			last = m[1]
			continue
		}
		if v := strings.TrimSpace(line); last != "" && v != "" {
			if res[last] == "" {
				res[last] = v
			} else {
				res[last] += "," + v
			}
		}
	}
	return res
}
