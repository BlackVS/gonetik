package rosparse

import (
	"regexp"
	"strings"
)

// LogEntry is one line of `/log print` output.
type LogEntry struct {
	Time    string   `json:"time"`
	Topics  []string `json:"topics"`
	Message string   `json:"message"`
}

var (
	// RouterOS prints three timestamp forms depending on entry age and
	// version: "18:13:36" (today, older versions), "jun/02 18:13:36"
	// (this year, older versions), "2026-07-02 18:13:36" (v7.10+).
	logDateRE  = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	logMonRE   = regexp.MustCompile(`^[a-z]{3}/\d{1,2}$`)
	logTimeRE  = regexp.MustCompile(`^\d{2}:\d{2}:\d{2}$`)
	logTopicRE = regexp.MustCompile(`^[a-z][a-z0-9!-]*(,[a-z0-9!-]+)*$`)
)

// ParseLog parses `/log print` / `/log print terse` output. Lines that do
// not carry a recognizable timestamp are treated as continuations of the
// previous entry's message (RouterOS does not wrap on exec channels, but
// scripts can log multi-line messages). An empty log is a valid empty list.
func ParseLog(out string) []LogEntry {
	var entries []LogEntry
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Fields(line)
		var ts string
		switch {
		case len(f) >= 2 && logDateRE.MatchString(f[0]) && logTimeRE.MatchString(f[1]):
			ts, f = f[0]+" "+f[1], f[2:]
		case len(f) >= 2 && logMonRE.MatchString(f[0]) && logTimeRE.MatchString(f[1]):
			ts, f = f[0]+" "+f[1], f[2:]
		case logTimeRE.MatchString(f[0]):
			ts, f = f[0], f[1:]
		default:
			if n := len(entries); n > 0 {
				entries[n-1].Message += "\n" + strings.TrimSpace(line)
			}
			continue
		}
		e := LogEntry{Time: ts}
		if len(f) > 0 && logTopicRE.MatchString(f[0]) {
			e.Topics = strings.Split(f[0], ",")
			f = f[1:]
		}
		e.Message = strings.Join(f, " ")
		entries = append(entries, e)
	}
	return entries
}

// HasTopic reports whether the entry carries the given topic.
func (e LogEntry) HasTopic(topic string) bool {
	for _, t := range e.Topics {
		if t == topic {
			return true
		}
	}
	return false
}
