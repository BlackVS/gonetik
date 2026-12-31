package jobs

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

var errFetchCA = errors.New("Router Fetch could not find a trusted CA. Review the chain and DNS and Fetch trust scopes.")
var errFetch = errors.New("Router Fetch did not return a valid DoH answer. Check HTTPS access, Fetch permissions, certificate trust and the resolver URL.")

// This deliberately accepts only a short, positive answer to our fixed A
// question. A redirect, HTML, HTTP error or unrelated answer cannot pass.
func validDoHAnswer(raw string) bool {
	if len(raw) > 4096 {
		return false
	}
	b, err := hex.DecodeString(raw)
	if err != nil || len(b) < 29 || string(b[:2]) != "\x00\x00" || b[2]&0xfa != 0x80 || b[3]&0x4f != 0 || binary.BigEndian.Uint16(b[4:]) != 1 || string(b[12:29]) != "\x07example\x03com\x00\x00\x01\x00\x01" {
		return false
	}
	count := int(binary.BigEndian.Uint16(b[6:]))
	if count == 0 {
		return false
	}
	rest := b[29:]
	for i := 0; i < count; i++ {
		switch {
		case len(rest) >= 2 && string(rest[:2]) == "\xc0\x0c":
			rest = rest[2:]
		case len(rest) >= 13 && string(rest[:13]) == string(b[12:25]):
			rest = rest[13:]
		default:
			return false
		}
		if len(rest) < 14 || string(rest[:4]) != "\x00\x01\x00\x01" || binary.BigEndian.Uint16(rest[8:]) != 4 {
			return false
		}
		rest = rest[14:]
	}
	return len(rest) == 0 && string(b[8:12]) == "\x00\x00\x00\x00"
}

// Fetch appends its own dns parameter. Keep this check out of state()
// so an operator can still replace an unusable current URL.
func dohFetchHost(endpoint string) (string, error) {
	host, err := dohHost(endpoint)
	if err != nil {
		return "", err
	}
	u, _ := url.Parse(endpoint) // Already parsed by dohHost.
	if u.Query().Has("dns") {
		return "", errURL
	}
	return host, nil
}

func (t dohTarget) fetch(ctx context.Context, endpoint string) error {
	if _, err := dohFetchHost(endpoint); err != nil {
		return err
	}
	f, ok := t.Session.(interface {
		FetchDoH(context.Context, string) string
	})
	if !ok {
		return errFetch
	}
	raw := f.FetchDoH(ctx, endpoint)
	if ctx.Err() != nil {
		return errFetch
	}
	if raw == "missing-ca" {
		return errFetchCA
	}
	if !validDoHAnswer(raw) {
		return errFetch
	}
	return nil
}

func (t dohTarget) dnsTrust(ctx context.Context, chain DoHChain) bool {
	if chain.Trust == dohReview {
		return false
	}
	if chain.Trust == dohShared || chain.Trust == dohBoth || chain.Trust == dohPresent {
		return true
	}
	scope := t.read(ctx, builtinTrust)
	if scope == "default" {
		scope = t.read(ctx, defaultTrust)
	}
	return validDoHScope(scope) && (scope == "all" || strings.Contains(";"+scope+";", ";dns;"))
}

// CheckDeviceDNS holds one device claim across both reads so a concurrent
// provider switch cannot mix settings from different operations.
func (e *Engine) CheckDeviceDNS(ctx context.Context, dev domain.Device) (DoHReport, error) {
	return e.checkDeviceDNS(ctx, dev, net.DefaultResolver.LookupNetIP, probeDoH)
}

func (e *Engine) checkDeviceDNS(ctx context.Context, dev domain.Device, lookup dohLookup, probe dohProbe) (DoHReport, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	ctx, release, err := e.claimDeviceForOp(ctx, dev.ID)
	if err != nil {
		return DoHReport{}, errors.New("Router busy. Try again later.")
	}
	defer release()
	r, err := e.CheckDoH(ctx, dev)
	if err != nil {
		return r, err
	}
	r.Settings = append(r.Settings, e.checkDoHEndpoint(ctx, dev.ID, &r, lookup, probe)...)
	return r, nil
}

// Check after the inventory read. Use the same pinned-session and destination
// policy as repair, without opening Safe Mode or writing to the router.
func (e *Engine) checkDoHEndpoint(ctx context.Context, id int64, report *DoHReport, lookup dohLookup, probe dohProbe) (rows []DoHRow) {
	err := e.withDoH(ctx, id, func(ctx context.Context, t dohTarget) error {
		raw, loadErr := e.Store.DNSProbes(ctx, id)
		names, parseErr := ParseDNSProbes(raw)
		resolver := DoHRow{"Router DNS", "Cannot use saved test domains. Review the advanced DNS settings.", dnsWarning}
		switch {
		case loadErr != nil || parseErr != nil:
		case len(names) == 0:
			resolver = t.resolverCheck(ctx)
		default:
			resolver, report.Probes = t.probeNames(ctx, names)
		}
		rows = append(rows, resolver)
		s, err := t.state(ctx)
		if err != nil {
			return err
		}
		if s.raw == "" {
			rows = append(rows, DoHRow{"Router Fetch", "Skipped because global DoH is not configured.", dnsSkipped})
			return nil
		}

		ep, private, err := t.destination(ctx, s.host, lookup)
		if err != nil {
			return err
		}
		if len(private) > 0 {
			rows = append(rows, DoHRow{"Provider name", "Skipped to avoid sending an internal provider name to a bootstrap server.", dnsSkipped})
		} else {
			rows = append(rows, t.bootstrapCheck(ctx, s.host))
		}
		var chain DoHChain
		var dnsTrusted bool
		roots, err := probe(ctx, ep)
		if err != nil {
			rows = append(rows, DoHRow{"Gonetik TLS", errProbe.Error(), dnsFailed})
		} else {
			chain = roots.describe(ctx, t, s.host, s.enabled)
			dnsTrusted = t.dnsTrust(ctx, chain)
			status := dnsInfo
			if !dnsTrusted {
				status = dnsWarning
			}
			rows = append(rows, DoHRow{"Gonetik TLS", s.host + " · Verified chain · SHA-256 " + chain.SHA256, dnsPassed}, DoHRow{"Router CA", chain.Trust, status})
		}
		fetchErr := t.fetch(ctx, s.raw)
		if fetchErr == errURL {
			fetchErr = errCurrentURL
		}
		report.advise(chain, s.enabled, dnsTrusted, fetchErr, resolver.Status, roots)
		if fetchErr != nil {
			status := dnsFailed
			if fetchErr == errCurrentURL {
				status = dnsWarning
			}
			rows = append(rows, DoHRow{"Router Fetch", fetchErr.Error(), status})
			return nil
		}
		rows = append(rows, DoHRow{"Router Fetch", "Verified HTTPS and received a DoH answer for example.com.", dnsPassed})
		return nil
	})
	if err != nil {
		if len(rows) == 0 {
			rows = append(rows, DoHRow{"Router DNS", "Not tested. Check the router connection and SSH identity.", dnsWarning})
		}
		return append(rows, DoHRow{"Router Fetch", err.Error(), dnsWarning})
	}
	return rows
}

// Exercise the normal DNS path, including the operator's forwarding rules.
// Never flush a shared cache or attribute an answer to a specific upstream.
func (t dohTarget) resolverCheck(ctx context.Context) DoHRow {
	row, _ := t.tryResolver(ctx)
	return row
}
func (t dohTarget) tryResolver(ctx context.Context) (DoHRow, bool) {
	const label = "Router DNS"
	for _, name := range []string{"example.org", "example.net", "example.com", "www.example.org"} {
		if t.read(ctx, `:put [:len [/ip dns cache find where name="`+name+`"]]`) != "0" {
			continue
		}
		v := t.read(ctx, `:put [:resolve domain-name="`+name+`" type=ipv4]`)
		if addr, err := netip.ParseAddr(v); err == nil && addr.Is4() && publicDoH(addr) {
			return DoHRow{label, "Router DNS answered for " + name + ". This does not identify the upstream server.", dnsPassed}, true
		}
		return DoHRow{label, "No usable public IPv4 answer for " + name + ". Check DNS connectivity, local rules and provider diagnostics.", dnsFailed}, true
	}
	return DoHRow{label, "No fresh test available. Names are cached or the cache cannot be read. Retry later.", dnsWarning}, false
}

// Query only the first server already configured on the router, for the
// configured provider name. Never forward a private profile or a test URL.
func (t dohTarget) bootstrapCheck(ctx context.Context, host string) DoHRow {
	const label = "Provider name"
	if parsed, err := dohHost("https://" + host + "/dns-query"); err != nil || parsed != host {
		return DoHRow{label, "Unsupported provider name.", dnsWarning}
	}
	v := t.read(ctx, `:local servers [/ip dns get servers]; :if ([:len $servers]=0) do={:set servers [/ip dns get dynamic-servers]}; :if ([:len $servers]>0) do={:put [:resolve domain-name="`+host+`" type=ipv4 server=[:pick $servers 0]]} else={:put "none"}`)
	if v == "none" {
		return DoHRow{label, "No bootstrap server. Check for a static address for the DoH hostname.", dnsWarning}
	}
	if a, err := netip.ParseAddr(v); err == nil && a.Is4() && publicDoH(a) {
		return DoHRow{label, "The first configured DNS server resolved the provider hostname.", dnsPassed}
	}
	return DoHRow{label, "Could not resolve the provider through the first configured DNS server. Check bootstrap DNS or static records.", dnsFailed}
}

// Advice is informational. Repair always repeats the live checks before
// presenting a plan and again before applying a confirmed change.
func (r *DoHReport) advise(chain DoHChain, enabled, dnsTrusted bool, fetchErr error, resolver DNSStatus, roots dohRoots) {
	// Custom domains may use a different forwarder from global DoH.
	if len(r.Probes) > 0 {
		resolver = dnsWarning
	}
	r.RepairPreview = false
	switch {
	case fetchErr == errFetchCA:
		r.Advice = "Router Fetch cannot verify the provider certificate. "
		if resolver == dnsPassed {
			r.Advice = "Router DNS answered, but Router Fetch cannot verify the provider certificate. "
		}
		switch {
		case enabled && resolver == dnsWarning:
			r.Advice += "Keep DNS verification enabled and check Fetch access to trusted CAs. "
			if len(r.Probes) > 0 {
				r.Advice += "Custom domains may use other forwarders. Gonetik excludes these results from global DoH repair advice."
			} else {
				r.Advice += "No fresh automatic DNS result is available. Retry Check DNS later. An uncached lookup may change the repair recommendation."
			}
		case enabled && resolver != dnsFailed:
			r.Advice += "Check Fetch access to trusted CAs on the router. Keep DNS verification enabled and run Check DNS again."
		case chain.Candidate != "" || chain.Trust == dohMissing:
			r.RepairPreview = true
			r.Advice += "Gonetik verified a root CA that may restore trust on the router."
		case chain.Multiple:
			r.Advice += "No single CA can be selected for import. Check DNS and Fetch trust on the router, then run Check DNS again."
		default:
			r.Advice += "Check the provider chain and CA permissions for DNS and Fetch on the router, then run Check DNS again."
		}
	case fetchErr != nil:
		r.Advice = fetchErr.Error()
	case !enabled && dnsTrusted:
		r.Advice = "Router Fetch verified the provider. RouterOS is still skipping certificate verification for DNS."
		r.RepairPreview = true
	case !enabled:
		r.Advice = "Fetch passed, but DNS trust is unclear. Check the router’s DNS trust settings before enabling verification."
	}
	if roots.single != nil && len(roots.single.Raw) > 2450 && r.RepairPreview {
		r.RepairPreview = false
		r.Advice = "This CA exceeds the router import size limit. Review the certificate on the router and run Check DNS again."
	}
}
