package jobs

import (
	"context"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
)

const dohURLHelp = "Use https://dns.example.org/dns-query as a model. Use at least two lowercase DNS labels with letters, digits or internal hyphens. Use port 443 and a nonempty path. Paths and queries allow ASCII letters, digits and ._~- with / in paths or =&+ in queries. Omit IP addresses, credentials, fragments and percent escapes. Fetch reserves the dns parameter."

var errURL = errors.New("Check the proposed DoH URL. " + dohURLHelp)
var errCurrentURL = errors.New("Gonetik cannot check the router's current DoH URL. Review IP > DNS > Use DoH Server on the router. " + dohURLHelp)
var errAddress = errors.New("Cannot verify the resolver address. Check DNS and the permitted destinations on the Gonetik host.")

var dohLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
var dohPath = regexp.MustCompile(`^/[a-zA-Z0-9._~/-]+(\?[a-zA-Z0-9._~=&+-]+)?$`)

func dohHost(raw string) (string, error) {
	if len(raw) > 768 || !strings.HasPrefix(raw, "https://") || strings.ContainsAny(raw, "#%\\") {
		return "", errURL
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Hostname() == "" || u.Host != u.Hostname() && u.Host != u.Hostname()+":443" || !dohPath.MatchString(strings.TrimPrefix(raw, "https://"+u.Host)) {
		return "", errURL
	}
	host := u.Hostname()
	parts := strings.Split(host, ".")
	if len(host) > 253 || len(parts) < 2 || strings.Trim(parts[len(parts)-1], "0123456789") == "" || strings.HasPrefix(parts[len(parts)-1], "0x") {
		return "", errURL
	}
	for _, part := range parts {
		if !dohLabel.MatchString(part) {
			return "", errURL
		}
	}
	return host, nil
}

// Reject special-use IPv4 ranges as well as loopback, private and link-local.
// The probe dials only a selected literal. No redirects or HTTP requests.
var dohReserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

func publicDoH(a netip.Addr) bool {
	if !a.Is4() || !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	for _, p := range dohReserved {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

type dohLookup func(context.Context, string, string) ([]netip.Addr, error)

func (t dohTarget) destination(ctx context.Context, host string, lookup dohLookup) (dohEndpoint, []netip.Addr, error) {
	for _, ep := range dohEndpoints {
		if ep.host == host {
			return ep, nil, nil
		}
	}
	addrs, err := lookup(ctx, "ip4", host+".")
	if err != nil || len(addrs) == 0 || len(addrs) > 32 {
		return dohEndpoint{}, nil, errAddress
	}
	// The host administrator can opt individual names into internal DNS.
	// No suffixes or wildcards. Never mix public and internal answers.
	private := addrs[0].IsPrivate()
	if private && !slices.Contains(t.privateHosts, host) {
		return dohEndpoint{}, nil, errAddress
	}
	for _, a := range addrs {
		if !a.Is4() || a.IsPrivate() != private || (!private && !publicDoH(a)) {
			return dohEndpoint{}, nil, errAddress
		}
	}
	sort.Slice(addrs, func(i, j int) bool { return addrs[i].Less(addrs[j]) })
	ep := dohEndpoint{host, addrs[0].String()}
	if !private {
		return ep, nil, nil
	}
	return ep, addrs, nil
}

const dohStateCmd = `:put ("doh:".[:tostr [/ip dns get verify-doh-cert]].":".[:convert [/ip dns get use-doh-server] to=hex])`

type dohState struct {
	raw, host string
	enabled   bool
}

func (t dohTarget) state(ctx context.Context) (dohState, error) {
	v := strings.Split(t.read(ctx, dohStateCmd), ":")
	if len(v) != 3 || v[0] != "doh" || (v[1] != "true" && v[1] != "false") || len(v[2]) > 1536 {
		return dohState{}, errState
	}
	b, err := hex.DecodeString(v[2])
	if err != nil {
		return dohState{}, errState
	}
	s := dohState{raw: string(b), enabled: v[1] == "true"}
	if s.raw != "" {
		s.host, err = dohHost(s.raw)
		if err != nil {
			return dohState{}, errCurrentURL
		}
	}
	return s, nil
}

func (t dohTarget) activeDestination(ctx context.Context) (dohEndpoint, bool, error) {
	s, err := t.state(ctx)
	if err != nil {
		return dohEndpoint{}, false, err
	}
	if s.raw == "" {
		return dohEndpoint{}, false, errors.New("Global DoH is not configured.")
	}
	ep, _, err := t.destination(ctx, s.host, net.DefaultResolver.LookupNetIP)
	return ep, s.enabled, err
}
