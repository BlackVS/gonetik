package rosparse

import (
	"regexp"
	"strings"
)

// FetchResult is the outcome of `/tool fetch`.
type FetchResult struct {
	Status     string `json:"status"` // final status: "finished", "failed", ...
	Downloaded string `json:"downloaded,omitempty"`
	Total      string `json:"total,omitempty"`
	Duration   string `json:"duration,omitempty"`
}

var fetchKVRE = regexp.MustCompile(`^\s*([a-z-]+):\s*(.*?)\s*$`)

// ParseFetch parses `/tool fetch` progress output, which repeats
// "key: value" blocks as the transfer advances; the last value of each key
// wins. RouterOS-level failures ("failure: connection refused") surface as
// a RouterError from the client before this parser runs.
func ParseFetch(out string) FetchResult {
	var res FetchResult
	for _, line := range strings.Split(out, "\n") {
		m := fetchKVRE.FindStringSubmatch(strings.TrimRight(line, "\r"))
		if m == nil {
			continue
		}
		switch m[1] {
		case "status":
			res.Status = m[2]
		case "downloaded":
			res.Downloaded = m[2]
		case "total":
			res.Total = m[2]
		case "duration":
			res.Duration = m[2]
		}
	}
	return res
}
