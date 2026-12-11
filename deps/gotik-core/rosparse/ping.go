package rosparse

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// PingProbe is one echo request/reply line.
type PingProbe struct {
	Seq    int     `json:"seq"`
	Host   string  `json:"host,omitempty"`
	Size   int     `json:"size,omitempty"`
	TTL    int     `json:"ttl,omitempty"`
	TimeMs float64 `json:"time_ms,omitempty"`
	Status string  `json:"status,omitempty"` // e.g. "timeout"; empty means reply received
}

// PingSummary is the trailing sent=/received= line.
type PingSummary struct {
	Sent          int     `json:"sent"`
	Received      int     `json:"received"`
	PacketLossPct float64 `json:"packet_loss_pct"`
	MinRTTMs      float64 `json:"min_rtt_ms,omitempty"`
	AvgRTTMs      float64 `json:"avg_rtt_ms,omitempty"`
	MaxRTTMs      float64 `json:"max_rtt_ms,omitempty"`
}

// PingResult is the parsed output of /ping.
type PingResult struct {
	Probes  []PingProbe `json:"probes"`
	Summary PingSummary `json:"summary"`
}

// ParsePing parses the tabular output of `/ping address=... count=...`:
//
//	SEQ HOST                                     SIZE TTL TIME       STATUS
//	  0 8.8.8.8                                    56 117 11ms635us
//	  1 192.0.2.1                                                    timeout
//	  sent=2 received=1 packet-loss=50% min-rtt=11ms635us ...
func ParsePing(out string) (*PingResult, error) {
	res := &PingResult{}
	sawSummary := false

	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "SEQ ") {
			continue
		}
		if strings.HasPrefix(line, "sent=") {
			parsePingSummary(line, &res.Summary)
			sawSummary = true
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		seq, err := strconv.Atoi(fields[0])
		if err != nil {
			continue // not a probe line (banner, blank column header, ...)
		}
		p := PingProbe{Seq: seq, Host: fields[1]}
		var status []string
		for _, f := range fields[2:] {
			if n, err := strconv.Atoi(f); err == nil {
				if p.Size == 0 {
					p.Size = n
				} else if p.TTL == 0 {
					p.TTL = n
				}
				continue
			}
			if d, ok := ParseDuration(f); ok {
				p.TimeMs = durToMs(d)
				continue
			}
			status = append(status, f)
		}
		p.Status = strings.Join(status, " ")
		res.Probes = append(res.Probes, p)
	}

	if !sawSummary && len(res.Probes) == 0 {
		return nil, fmt.Errorf("rosparse: unrecognized ping output: %q", strings.TrimSpace(out))
	}
	return res, nil
}

func parsePingSummary(line string, s *PingSummary) {
	for _, kv := range strings.Fields(line) {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		switch k {
		case "sent":
			s.Sent, _ = strconv.Atoi(v)
		case "received":
			s.Received, _ = strconv.Atoi(v)
		case "packet-loss":
			s.PacketLossPct, _ = strconv.ParseFloat(strings.TrimSuffix(v, "%"), 64)
		case "min-rtt":
			if d, ok := ParseDuration(v); ok {
				s.MinRTTMs = durToMs(d)
			}
		case "avg-rtt":
			if d, ok := ParseDuration(v); ok {
				s.AvgRTTMs = durToMs(d)
			}
		case "max-rtt":
			if d, ok := ParseDuration(v); ok {
				s.MaxRTTMs = durToMs(d)
			}
		}
	}
}

func durToMs(d time.Duration) float64 {
	return float64(d.Microseconds()) / 1000.0
}
