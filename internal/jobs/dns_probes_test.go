package jobs

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func TestDNSProbesParse(t *testing.T) {
	label := strings.Repeat("a", 63)
	max := strings.Repeat(label+".", 3) + label[:61]
	for _, raw := range []string{" \tExample.ORG.\r\n\n", max, "router-1.lan", "xn--test.local", "a.123a"} {
		v, err := ParseDNSProbes(raw)
		if err != nil || len(v) != 1 || v[0] != strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), ".")) {
			t.Fatal(raw, v, err)
		}
	}
	if v, err := ParseDNSProbes(" \r\n\t"); len(v) != 0 || err != nil {
		t.Fatal(v, err)
	}
	for _, raw := range []string{"a", "a..b", "-a.b", "a-.b", "a.b..", "a.b\r", "a.b:443", "a.b/foo", "a.b\tc", "a.b$foo", "a.b;", "a.b\\", "a.\"b", "a.b\x00", "x.K", "127.0.0.1", "::1", "a.0", "foo.local\nFOO.local.", label + "a.com", max + "x", "*.org", "https://a.b"} {
		if _, err := ParseDNSProbes(raw); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
	var raw string
	for i := 0; i <= DNSProbeLimit; i++ {
		raw += fmt.Sprintf("n%d.test\n", i)
		if _, err := ParseDNSProbes(raw); (err == nil) != (i < DNSProbeLimit) {
			t.Fatal(raw, err)
		}
	}
}

type probeFixture struct {
	*dohSession
	cancel context.CancelFunc
}

func (p probeFixture) ProbeDNS(ctx context.Context, name string) (string, string) {
	switch name {
	case "public.test":
		return "0", "1.1.1.1"
	case "internal.test":
		return "2", "10.1.1.1"
	case "unknown.test":
		return "00", "192.168.5.5"
	case "timeout.test":
		p.cancel()
		return "0", "1.1.1.1"
	}
	return "", ""
}
func TestDNSProbesMixedResults(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tg := dohTarget{Session: probeFixture{&dohSession{}, cancel}}
	summary, rows := tg.probeNames(ctx, []string{"public.test", "internal.test", "unknown.test", "bad.test", "timeout.test", "skip.test"})
	if summary.Status != dnsFailed || !strings.Contains(summary.Detail, "3 of 6") || len(rows) != 6 {
		t.Fatal(summary, rows)
	}
	for i, part := range []string{"No matching", "was present", "unknown", "No valid", "timed out", "Not tested"} {
		if !strings.Contains(rows[i].Detail, part) || rows[i].Warning() != (i >= 3) {
			t.Error(rows[i])
		}
	}
}

// Use the same replies for saved domains in every edition and for Pro comparisons.
var dnsAnswerCases = []struct{ answer, kind string }{
	{"0.0.0.0", "unspecified"}, {"127.0.0.1", "loopback"}, {"169.254.1.1", "link-local"},
	{"100.63.255.255", "IPv4"}, {"100.64.0.0", "shared (CGNAT)"}, {"100.64.0.15", "shared (CGNAT)"},
	{"100.127.255.255", "shared (CGNAT)"}, {"100.128.0.0", "IPv4"}, {"10.0.0.1", "private"},
	{"8.8.8.8", "IPv4"}, {"192.0.2.1", "IPv4"}, {"224.0.0.1", "multicast"}, {"255.255.255.255", "limited broadcast"},
	{"", ""}, {"010.1.1.1", ""}, {"10.0.0.256", ""}, {"10.0.0.1:53", ""}, {"::1", ""}, {"::ffff:10.1.1.1", ""},
	{"10.1.1.1%zone", ""}, {"10.1.1.1\n10.1.1.2", ""}, {"raw transport error", ""},
}

type replyProbe struct {
	*dohSession
	reply string
}

func (p replyProbe) ProbeDNS(context.Context, string) (string, string) {
	return "1", p.reply
}

func TestDNSProbesAnswerTypes(t *testing.T) {
	for _, tc := range dnsAnswerCases {
		t.Run(tc.answer, func(t *testing.T) {
			target := dohTarget{Session: replyProbe{&dohSession{}, tc.answer}}
			summary, rows := target.probeNames(context.Background(), []string{"host.test"})
			if len(rows) != 1 {
				t.Fatal(rows)
			}
			status, count, detail := dnsPassed, "1 of 1", "Answer received · "+tc.kind+"."
			if tc.kind == "" {
				status, count, detail = dnsFailed, "0 of 1", "No valid IPv4 answer."
			}
			if summary.Status != status || !strings.HasPrefix(summary.Detail, count) || rows[0].Status != status || !strings.HasPrefix(rows[0].Detail, detail) || !strings.Contains(rows[0].Detail, "cache entry was present") {
				t.Fatal(summary, rows)
			}
			if tc.answer != "" && strings.Contains(summary.Detail+rows[0].Detail, tc.answer) {
				t.Fatal("raw reply in report")
			}
		})
	}
}
