package jobs

import (
	"context"
	"crypto/x509"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

type endpointSession struct {
	probeFixture
	cached                      bool
	answer                      string
	bootstrap, lookups, fetched []string
}

func (s *endpointSession) Run(ctx context.Context, cmd string) (string, error) {
	switch {
	case strings.HasPrefix(cmd, ":put [:len [/ip dns cache find"):
		if s.cached {
			return "1", nil
		}
		return "0", nil
	case strings.Contains(cmd, ":resolve") && strings.Contains(cmd, "server="):
		s.bootstrap = append(s.bootstrap, cmd)
		return "1.1.1.1", nil
	case strings.Contains(cmd, ":resolve"):
		s.lookups = append(s.lookups, cmd)
		return s.answer, nil
	case strings.Contains(cmd, "/certificate find"):
		return "0", nil
	}
	return s.dohSession.Run(ctx, cmd)
}

func (s *endpointSession) FetchDoH(_ context.Context, endpoint string) string {
	s.fetched = append(s.fetched, endpoint)
	return "missing-ca"
}

func TestDNSAssembledReport(t *testing.T) {
	const public = "resolver.example.org"
	const private = "resolver.internal.test"
	const full = "Provider name=Passed, Gonetik TLS=Passed, Router CA=Warning, Router Fetch=Failed"
	const custom = "Custom domains may use other forwarders"
	var customAdvice string
	for _, tc := range []struct {
		name, host, probe       string
		cached, noPin, reserved bool
		dns                     DNSStatus
		tail, advice            string
		preview                 bool
	}{
		{name: "reserved current query", host: public, reserved: true, dns: dnsPassed, tail: "Provider name=Passed, Gonetik TLS=Passed, Router CA=Warning, Router Fetch=Warning", advice: errCurrentURL.Error()},
		{name: "custom success", host: public, probe: "internal.test", dns: dnsPassed, tail: full, advice: custom},
		{name: "custom failure", host: public, probe: "bad.test", dns: dnsFailed, tail: full, advice: custom},
		{name: "cached automatic", host: public, cached: true, dns: dnsWarning, tail: full, advice: "Retry Check DNS later"},
		{name: "failed fresh automatic", host: public, dns: dnsFailed, tail: full, advice: "may restore trust", preview: true},
		{name: "successful fresh automatic", host: public, dns: dnsPassed, tail: full, advice: "Router DNS answered"},
		{name: "private", host: private, dns: dnsPassed, tail: "Provider name=Skipped, Gonetik TLS=Passed, Router CA=Warning, Router Fetch=Failed", advice: "Router DNS answered"},
		{name: "absent", dns: dnsPassed, tail: "Router Fetch=Skipped"},
		{name: "untested", host: public, noPin: true, dns: dnsWarning, tail: "Router Fetch=Warning"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			url := ""
			if tc.host != "" {
				url = "https://" + tc.host + "/dns-query"
				if tc.reserved {
					url += "?dns=private"
				}
			}
			session := &dohSession{replies: map[string]string{
				globalDoH: fmt.Sprintf("%d:true:1:0", len(url)), globalProvider: "other", forwarderDoH: "0",
				builtinTrust: "fetch", routerTime: fmt.Sprint(time.Now().UnixNano()), dohStateCmd: fmt.Sprintf("doh:true:%x", url),
			}}
			s := &endpointSession{cached: tc.cached, probeFixture: probeFixture{dohSession: session}}
			if tc.dns == dnsPassed {
				s.answer = "1.1.1.1"
			}
			e, st := testEngine(t, &fakeDialer{session: s}, nil)
			e.DoHPrivateHosts = []string{private}
			id, err := st.CreateDevice(ctx, domain.Device{Name: "fixture", Address: "unused"})
			if err != nil {
				t.Fatal(err)
			}
			dev, err := st.GetDevice(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			if !tc.noPin {
				if err := st.PinHostKey(ctx, id, "ssh-ed25519", "pin", "fp"); err != nil {
					t.Fatal(err)
				}
			}
			if tc.probe != "" {
				if err := st.SaveDNSProbes(ctx, id, dev.InstanceID, "test", []string{tc.probe}); err != nil {
					t.Fatal(err)
				}
			}
			ip := "1.1.1.1"
			if tc.host == private {
				ip = "10.0.0.5"
			}
			lookup := func(_ context.Context, network, name string) ([]netip.Addr, error) {
				if network != "ip4" || name != tc.host+"." || url == "" || tc.noPin {
					t.Fatalf("unexpected lookup %q", name)
				}
				return []netip.Addr{netip.MustParseAddr(ip)}, nil
			}
			probe := func(_ context.Context, ep dohEndpoint) (dohRoots, error) {
				if ep != (dohEndpoint{tc.host, ip}) || url == "" || tc.noPin {
					t.Fatalf("unexpected TLS target %+v", ep)
				}
				return dohRoots{single: &x509.Certificate{Raw: []byte("fixture")}}, nil
			}
			report, err := e.checkDeviceDNS(ctx, dev, lookup, probe)
			if err != nil {
				t.Fatal(err)
			}
			var rows []string
			for _, r := range report.Settings {
				switch r.Label {
				case "Router DNS", "Provider name", "Gonetik TLS", "Router CA", "Router Fetch":
					rows = append(rows, r.Label+"="+string(r.Status))
					if r.Detail == "" {
						t.Errorf("missing detail for %s", r.Label)
					}
				}
			}
			if got, want := strings.Join(rows, ", "), "Router DNS="+string(tc.dns)+", "+tc.tail; got != want {
				t.Fatalf("rows %q, want %q", got, want)
			}
			if tc.host == public && !tc.noPin {
				if len(s.bootstrap) != 1 || !strings.Contains(s.bootstrap[0], `domain-name="`+public+`"`) {
					t.Fatal("bootstrap", s.bootstrap)
				}
			} else if len(s.bootstrap) != 0 {
				t.Fatal("unexpected bootstrap", s.bootstrap)
			}
			if tc.reserved {
				if report.Advice != errCurrentURL.Error() || report.Settings[len(report.Settings)-1].Detail != errCurrentURL.Error() || len(s.fetched) != 0 {
					t.Fatal("reserved current query must give current URL guidance without dispatch")
				}
			} else if url != "" && !tc.noPin {
				if len(s.fetched) != 1 || s.fetched[0] != url {
					t.Fatal("fetch", s.fetched)
				}
			} else if len(s.fetched) != 0 {
				t.Fatal("unexpected Fetch")
			}
			if tc.probe != "" || tc.cached || tc.noPin {
				if len(s.lookups) != 0 {
					t.Fatal("unexpected automatic lookup")
				}
			} else if len(s.lookups) != 1 || !strings.Contains(s.lookups[0], `domain-name="example.org"`) {
				t.Fatal("expected a fresh automatic lookup", s.lookups)
			}
			if report.RepairPreview != tc.preview || !strings.Contains(report.Advice, tc.advice) || (tc.advice == "" && report.Advice != "") {
				t.Fatalf("preview=%v advice=%q", report.RepairPreview, report.Advice)
			}
			if tc.probe != "" {
				if len(report.Probes) != 1 || report.Probes[0].Label != tc.probe || report.Probes[0].Status != tc.dns || strings.Contains(report.Advice, tc.probe) {
					t.Fatalf("custom result %+v", report)
				}
				if customAdvice != "" && report.Advice != customAdvice {
					t.Fatal("custom answer changed global advice")
				}
				customAdvice = report.Advice
			} else if len(report.Probes) != 0 {
				t.Fatal("unexpected custom results")
			}
		})
	}
}
