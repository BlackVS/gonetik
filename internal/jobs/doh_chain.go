package jobs

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/BlackVS/gonetik/internal/driver"
)

// Never dial an address from router output, including redirects or bootstrap DNS.
// These are independent reference paths. A router can see a different CDN edge.
type dohEndpoint struct{ host, ip string }

var dohEndpoints = []dohEndpoint{
	{"cloudflare-dns.com", "1.1.1.1"},
	{"dns.google", "8.8.8.8"},
	{"dns.quad9.net", "9.9.9.9"},
	{"dns.adguard-dns.com", "94.140.14.14"},
}

func (p dohEndpoint) url() string { return "https://" + p.host + "/dns-query" }
func fingerprint(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func dohHash(v any) string        { b, _ := json.Marshal(v); return fingerprint(b) }

var errProbe = errors.New("Cannot verify the TLS chain from Gonetik. Check connectivity, time, server name and system trust. No router changes.")
var errState = errors.New("Cannot verify current router settings. Check SSH identity, permissions and clock, then try again.")

// Keep every verified root ID for confirmation, even when one shorter
// path can supply a candidate for an isolated trust check.
type dohRoots struct {
	single       *x509.Certificate
	alternatives []string
	preferred    *x509.Certificate
}
type dohProbe func(context.Context, dohEndpoint) (dohRoots, error)

// Input is exclusively the hostname-verified TLS connection's VerifiedChains.
func verifiedRoots(chains [][]*x509.Certificate) (dohRoots, error) {
	var ids []string
	var root, preferred *x509.Certificate
	shortest := 0
	for _, chain := range chains {
		if len(chain) < 2 {
			return dohRoots{}, errProbe
		}
		root = chain[len(chain)-1]
		if root == nil || !root.IsCA || len(root.Raw) == 0 {
			return dohRoots{}, errProbe
		}
		// A cross-signed route may reach another root through extra intermediates.
		// Prefer the shortest verified path only if its anchor is unambiguous.
		if shortest == 0 || len(chain) < shortest {
			shortest, preferred = len(chain), root
		} else if len(chain) == shortest && preferred != nil && !preferred.Equal(root) {
			preferred = nil
		}
		id := fingerprint(root.Raw)
		if !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
		if len(ids) > 4 {
			return dohRoots{}, errProbe
		}
	}
	if len(ids) > 1 {
		slices.Sort(ids)
		if preferred != nil && (len(preferred.Raw) > 2450 || preferred.CheckSignatureFrom(preferred) != nil || string(preferred.RawIssuer) != string(preferred.RawSubject)) {
			preferred = nil
		}
		return dohRoots{alternatives: ids, preferred: preferred}, nil
	}
	if root == nil || root.CheckSignatureFrom(root) != nil || string(root.RawIssuer) != string(root.RawSubject) {
		return dohRoots{}, errProbe
	}
	return dohRoots{single: root}, nil
}

func (r dohRoots) describe(ctx context.Context, t dohTarget, host string, on bool) DoHChain {
	result := DoHChain{Host: host, Enabled: on}
	if r.single != nil {
		result.SHA256 = fingerprint(r.single.Raw)
		result.Trust = t.trust(ctx, result.SHA256)
		return result
	}
	result.Multiple = true
	result.SHA256 = strings.Join(r.alternatives, " / ")
	result.Trust = "Multiple verified roots."
	allMissing := true
	for i, id := range r.alternatives {
		scope := t.trust(ctx, id)
		if scope != dohMissing {
			allMissing = false
		}
		switch scope {
		case dohBoth:
			scope = "DNS and Fetch"
		case dohPresent:
			scope = "DNS only"
		case dohShared:
			scope = "all services"
		case dohMissing:
			scope = "no imported match"
		default:
			result.Trust = dohReview
			return result
		}
		result.Trust += fmt.Sprintf(" Root %d: %s.", i+1, scope)
	}
	if allMissing && r.preferred != nil {
		result.Candidate = fingerprint(r.preferred.Raw)
		result.Trust += " One root has the shortest verified chain."
	} else {
		result.Trust += " Only existing router trust will be used. No CA will be imported."
	}
	return result
}

func probeDoH(ctx context.Context, p dohEndpoint) (dohRoots, error) {
	state, err := verifiedDoHConnection(ctx, p)
	if err != nil {
		return dohRoots{}, err
	}
	return peerRoots(p.host, state)
}

func verifiedDoHConnection(ctx context.Context, p dohEndpoint) (tls.ConnectionState, error) {
	ctx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	d := tls.Dialer{Config: &tls.Config{ServerName: p.host, MinVersion: tls.VersionTLS12}}
	c, err := d.DialContext(ctx, "tcp4", p.ip+":443")
	if err != nil {
		return tls.ConnectionState{}, errProbe
	}
	defer c.Close()
	return c.(*tls.Conn).ConnectionState(), nil
}

// Narrow system-verified paths to a single trust anchor using only the
// intermediates sent on this connection. Never promote a peer-supplied CA.
func peerRoots(host string, state tls.ConnectionState) (dohRoots, error) {
	roots, err := verifiedRoots(state.VerifiedChains)
	if err != nil || host == "" || len(state.PeerCertificates) == 0 {
		return dohRoots{}, errProbe
	}
	anchor := roots.single
	if anchor == nil {
		anchor = roots.preferred
	}
	if anchor == nil {
		return roots, nil
	}
	opts := x509.VerifyOptions{DNSName: host, Roots: x509.NewCertPool(), Intermediates: x509.NewCertPool()}
	opts.Roots.AddCert(anchor)
	for _, cert := range state.PeerCertificates[1:] {
		opts.Intermediates.AddCert(cert)
	}
	if _, err := state.PeerCertificates[0].Verify(opts); err != nil {
		if roots.single != nil {
			return dohRoots{}, errProbe
		}
		roots.preferred = nil
	}
	return roots, nil
}

type DoHChain struct {
	Host, SHA256, Trust string
	Candidate           string
	Enabled, Multiple   bool
}
type dohTarget struct {
	binding        string
	forwardBinding string
	privateHosts   []string
	driver.Session
}

func (e *Engine) withDoH(ctx context.Context, id int64, fn func(context.Context, dohTarget) error) error {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	ctx, release, err := e.claimDeviceForOp(ctx, id)
	if err != nil {
		return errors.New("Router busy. Try again later.")
	}
	defer release()
	dev, err := e.Store.GetDevice(ctx, id)
	if err != nil || dev.InstanceID == "" || e.Dialer == nil {
		return errState
	}
	pin, err := e.Store.KnownHostKey(ctx, id)
	if err != nil || pin == "" {
		return errState
	}
	pending, err := e.Store.SSHIdentityChange(ctx, id)
	if err != nil || pending != nil {
		return errState
	}
	s, err := e.Dialer.Dial(ctx, dev)
	if err != nil {
		return errState
	}
	defer s.Close()
	return fn(ctx, dohTarget{forwardBinding: dohHash([]any{id, dev.InstanceID, dev.Address, dev.Port, pin, dev.CredentialID, dev.Driver}), binding: dohHash([]any{id, dev.InstanceID, dev.Address, dev.Port, pin}), Session: s, privateHosts: e.DoHPrivateHosts})
}
func (t dohTarget) read(ctx context.Context, q string) string {
	v, err := t.Run(ctx, q)
	if err != nil || len(v) > 4096 {
		return ""
	}
	return strings.TrimSpace(v)
}

func (t dohTarget) endpoint(ctx context.Context) (dohEndpoint, bool, error) {
	ep, on, err := t.fixedEndpoint(ctx)
	if err != nil || ep.host != "" {
		return ep, on, err
	}
	return t.activeDestination(ctx)
}

func (t dohTarget) fixedEndpoint(ctx context.Context) (dohEndpoint, bool, error) {
	for _, p := range dohEndpoints {
		v := t.read(ctx, `:if ([/ip dns get use-doh-server]="`+p.url()+`") do={:put [:tostr [/ip dns get verify-doh-cert]]} else={:put "other"}`)
		switch v {
		case "true", "false":
			return p, v == "true", nil
		case "other":
			continue
		default:
			return dohEndpoint{}, false, errState
		}
	}
	return dohEndpoint{}, false, nil
}

const (
	dohMissing = "No matching imported root. Built-in trust may still apply."
	dohBoth    = "Matching imported root trusted for DNS and Fetch."
	dohPresent = "Matching imported root trusted for DNS only."
	dohShared  = "Matching imported root already trusted for all services. Its scope will not change."
	dohReview  = "Existing certificate, ambiguous scope or unavailable inventory. Review on the router."
)

func certLookup(fp string) string { return `/certificate find where fingerprint="` + fp + `"` }
func (t dohTarget) trust(ctx context.Context, fp string) string {
	v := t.read(ctx, `:local ids [`+certLookup(fp)+`]; :if ([:len $ids]=1) do={:put ([:tostr [/certificate get $ids trusted]].":".[:tostr [/certificate get $ids trust-store]])} else={:put [:len $ids]}`)
	switch v {
	case "0":
		return dohMissing
	case "true:all":
		return dohShared
	case "true:fetch;dns", "true:dns;fetch", "true:fetch,dns", "true:dns,fetch":
		return dohBoth
	case "true:dns":
		return dohPresent
	}
	return dohReview
}
func (e *Engine) CheckDoHChain(ctx context.Context, id int64) (result DoHChain, err error) {
	err = e.withDoH(ctx, id, func(ctx context.Context, t dohTarget) error {
		ep, on, err := t.endpoint(ctx)
		if err != nil {
			return err
		}
		roots, err := probeDoH(ctx, ep)
		if err != nil {
			return errProbe
		}
		result = roots.describe(ctx, t, ep.host, on)
		return nil
	})
	return
}
