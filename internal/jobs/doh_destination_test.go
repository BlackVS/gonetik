package jobs

import (
	"context"
	"net/netip"
	"strings"
	"testing"
)

func TestDoHDestinationURL(t *testing.T) {
	for _, raw := range []string{"https://dns.example.org/a", "https://dns.example.org:443/a/B_-.~?profile=abc&b=1+2", "https://dns.example.org/" + strings.Repeat("x", 744)} {
		if host, err := dohHost(raw); err != nil || host != "dns.example.org" {
			t.Fatal(err)
		}
	}
	for _, s := range []string{"dns.example.org", "dns.example.org/", "127.0.0.1/x", "[::1]/x", "0177.0.0.1/x", "a.0x7f/x", "localhost/x", "a..b/x", "a.-b/x", "DNS.example/x", "dns.example./x", "dns.example:0443/x", "a.b:80/x", "a.b:/x", "user:private@a.b/x", "a.b/%2f", "a.b/x#private", "a.b/x\n", "a.b/x$var", "a.b/x;", "a.b/x\"", "a.b/x\\a", "a.b/a b", "a.b/a?", "a.b/ü", strings.Repeat("a", 64) + ".org/dns", "dns.example.org/" + strings.Repeat("a", 745)} {
		if h, e := dohHost("https://" + s); e != errURL || h != "" {
			t.Errorf("accepted %q", s)
		}
	}
	if _, e := dohHost("http://example.org/path"); e == nil {
		t.Fatal("http")
	}
}

func TestDoHAddressPolicy(t *testing.T) {
	const host = "dns.example.org"
	for _, s := range []string{"0.0.0.0", "127.0.0.1", "10.1.1.1", "192.168.1.1", "172.16.0.1", "169.254.169.254", "100.64.0.1", "192.0.0.1", "192.0.2.1", "198.18.1.2", "198.51.100.1", "203.0.113.1", "192.88.99.1", "224.0.0.1", "250.1.2.3", "::1", "::ffff:8.8.8.8", "fc00::1"} {
		if publicDoH(netip.MustParseAddr(s)) {
			t.Fatal(s)
		}
	}
	for _, tc := range []struct{ allowed, answers, want string }{
		{"", "8.8.8.8 1.1.1.1", "1.1.1.1"}, {"", "10.0.0.3", ""}, {"*.example.org", "10.0.0.3", ""}, {"example.org", "10.0.0.3", ""}, {host, "10.0.0.3", "10.0.0.3"}, {host, "10.0.0.4", "10.0.0.4"}, {host, "8.8.8.8 10.0.0.4", ""}, {host, "10.0.0.4 8.8.8.8", ""}, {host, "169.254.169.254", ""}, {host, "fc00::1", ""}, {"", "", ""}, {"", strings.Repeat("1.1.1.1 ", 33), ""},
	} {
		tg := dohTarget{privateHosts: []string{tc.allowed}}
		ep, _, e := tg.destination(context.Background(), host, func(_ context.Context, n, h string) ([]netip.Addr, error) {
			if n != "ip4" || h != host+"." {
				t.Fatal(n, h)
			}
			var a []netip.Addr
			for _, v := range strings.Fields(tc.answers) {
				a = append(a, netip.MustParseAddr(v))
			}
			return a, nil
		})
		if ep.ip != tc.want || (e != nil) != (tc.want == "") {
			t.Fatal(tc, e)
		}
	}
}
func TestDoHStateBoundary(t *testing.T) {
	for _, s := range []string{"", "doh:false:00", "doh:true:f", "doh:yes:", "doh:false::", "doh:true:" + strings.Repeat("00", 769)} {
		tg := dohTarget{Session: &dohSession{replies: map[string]string{dohStateCmd: s}}}
		if _, err := tg.state(context.Background()); err == nil {
			t.Fatal("accepted malformed state")
		}
	}
}
