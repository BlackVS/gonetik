// Package rosparse parses RouterOS CLI output into structured Go values.
// Every parser is golden-tested against recorded output.
package rosparse

import (
	"regexp"
	"strconv"
	"time"
)

// RouterOS prints durations as concatenated segments, e.g. "11ms635us",
// "1m2s", "4w2d". Longer unit names must be matched before their prefixes.
var (
	durationRE     = regexp.MustCompile(`^(?:\d+(?:us|ms|s|m|h|d|w))+$`)
	durationPartRE = regexp.MustCompile(`(\d+)(us|ms|s|m|h|d|w)`)

	durationUnits = map[string]time.Duration{
		"us": time.Microsecond,
		"ms": time.Millisecond,
		"s":  time.Second,
		"m":  time.Minute,
		"h":  time.Hour,
		"d":  24 * time.Hour,
		"w":  7 * 24 * time.Hour,
	}
)

// ParseDuration parses a RouterOS-formatted duration. The second return is
// false if s is not a duration.
func ParseDuration(s string) (time.Duration, bool) {
	if !durationRE.MatchString(s) {
		return 0, false
	}
	var total time.Duration
	for _, m := range durationPartRE.FindAllStringSubmatch(s, -1) {
		n, err := strconv.Atoi(m[1])
		if err != nil {
			return 0, false
		}
		total += time.Duration(n) * durationUnits[m[2]]
	}
	return total, true
}
