package jobs

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

var probeLabel = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
var probeSuffix = regexp.MustCompile(`[a-zA-Z]`)

func ParseDNSProbes(raw string) ([]string, error) {
	var names []string
	seen := make(map[string]bool)
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		line = strings.Trim(line, " \t")
		if line == "" {
			continue
		}
		name := strings.TrimSuffix(line, ".")
		parts := strings.Split(name, ".")
		invalid := errors.New("Enter a DNS name such as host.example.org without a URL, IP address or port.")
		if len(name) > 253 || len(parts) < 2 || !probeSuffix.MatchString(parts[len(parts)-1]) {
			return nil, invalid
		}
		for _, label := range parts {
			if !probeLabel.MatchString(label) {
				return nil, invalid
			}
		}
		name = strings.ToLower(name)
		if seen[name] {
			return nil, errors.New("Enter each test domain only once.")
		}
		seen[name] = true
		names = append(names, name)
		if len(names) > DNSProbeLimit {
			return nil, fmt.Errorf("Too many test domains for this edition (maximum %d).", DNSProbeLimit)
		}
	}
	return names, nil
}

// A record data is never used to select a DNS server or a connection target.
func parseDNSAnswer(v string) netip.Addr {
	a, err := netip.ParseAddr(v)
	if err != nil || !a.Is4() {
		return netip.Addr{}
	}
	return a
}

var sharedIPv4 = netip.MustParsePrefix("100.64.0.0/10")

// Only annotate well-known ranges. Other addresses carry no reachability claim.
func dnsAnswerKind(a netip.Addr) string {
	kind := "IPv4"
	switch {
	case a.IsUnspecified():
		kind = "unspecified"
	case a.IsLoopback():
		kind = "loopback"
	case a.IsLinkLocalUnicast():
		kind = "link-local"
	case a.IsPrivate():
		kind = "private"
	case sharedIPv4.Contains(a):
		kind = "shared (CGNAT)"
	case a.IsMulticast():
		kind = "multicast"
	case a.As4() == [4]byte{255, 255, 255, 255}:
		kind = "limited broadcast"
	}
	return kind
}

type dnsProbeSession interface {
	ProbeDNS(context.Context, string) (cache, answer string)
}

// Limit custom checks so that an unresponsive domain cannot consume the
// entire device budget. Never use these results as a CA repair signal.
func (t dohTarget) probeNames(ctx context.Context, names []string) (DoHRow, []DoHRow) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	s, ok := t.Session.(dnsProbeSession)
	var rows []DoHRow
	passed := 0
	for _, name := range names {
		row := DoHRow{name, "Not tested. Check the connection or retry with fewer names.", dnsWarning}
		if ok && ctx.Err() == nil {
			one, stop := context.WithTimeout(ctx, 6*time.Second)
			cache, answer := s.ProbeDNS(one, name)
			timedOut := one.Err() != nil
			stop()
			detail := "Cache status unknown."
			switch n := dohCount(cache); {
			case n == 0:
				detail = "No matching cache entry before lookup."
			case n > 0:
				detail = "A cache entry was present before lookup."
			}
			addr := parseDNSAnswer(answer)
			switch {
			case timedOut:
				row.Detail = "Lookup timed out. " + detail
				row.Status = dnsFailed
			case addr.IsValid():
				row.Detail = "Answer received · " + dnsAnswerKind(addr) + ". " + detail
				row.Status = dnsPassed
				passed++
			default:
				row.Detail = "No valid IPv4 answer. Check the name and forwarding rules. " + detail
				row.Status = dnsFailed
			}
		}
		rows = append(rows, row)
	}
	return DoHRow{"Router DNS", fmt.Sprintf("%d of %d test domains resolved. This does not identify the upstream server.", passed, len(names)), (DoHReport{Settings: rows}).Status()}, rows
}
