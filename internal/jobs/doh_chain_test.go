package jobs

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDoHVerifiedRoot(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	c, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{RootCAs: pool, ServerName: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	leaf := c.ConnectionState().PeerCertificates[0]
	if _, err = verifiedRoots([][]*x509.Certificate{{leaf}}); err == nil {
		t.Fatal("direct leaf trust")
	}
	if _, err = verifiedRoots(nil); err == nil {
		t.Fatal("empty chain")
	}
}
func TestDoHReference(t *testing.T) {
	for _, p := range dohEndpoints {
		s := &dohSession{replies: map[string]string{}}
		target := dohTarget{Session: s}
		for _, q := range dohEndpoints {
			v := "other"
			if p == q {
				v = "false"
			}
			s.replies[`:if ([/ip dns get use-doh-server]="`+q.url()+`") do={:put [:tostr [/ip dns get verify-doh-cert]]} else={:put "other"}`] = v
		}
		got, flag, err := target.endpoint(context.Background())
		if err != nil || got != p || flag {
			t.Fatal("endpoint", p)
		}
		for k := range s.replies {
			s.replies[k] = "https://private.invalid/?key=secret"
		}
		if _, _, err := target.endpoint(context.Background()); err == nil || strings.Contains(err.Error(), "secret") {
			t.Fatal("unsafe response")
		}
	}
}

func TestDoHUniqueRoot(t *testing.T) {
	root := func() *x509.Certificate {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(2), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	a, b := root(), root()
	for _, size := range []int{2450, 2451} {
		sized := *a
		sized.Raw = make([]byte, size)
		r, err := verifiedRoots([][]*x509.Certificate{{{}, &sized}, {{}, {}, b}})
		if err != nil || (r.preferred != nil) != (size == 2450) {
			t.Fatal("DER size bound", size, err)
		}
	}
	invalid := *a
	invalid.RawIssuer = []byte("not self issued")
	r, err := verifiedRoots([][]*x509.Certificate{{{}, &invalid}, {{}, {}, b}})
	if err != nil || r.preferred != nil {
		t.Fatal("unusable shortest root")
	}
	leaf := &x509.Certificate{}
	if r, err := verifiedRoots([][]*x509.Certificate{{leaf, a}, {leaf, a}}); err != nil || r.single != a {
		t.Fatal("unique root")
	}
	for _, chains := range [][][]*x509.Certificate{{{leaf, nil}}, {{leaf, &x509.Certificate{IsCA: true}}}, {{leaf, &x509.Certificate{Raw: []byte("leaf")}}}, {{leaf, leaf}}, {{leaf, a}, {leaf, b}, {leaf, root()}, {leaf, root()}, {leaf, root()}}} {
		if _, err := verifiedRoots(chains); err == nil {
			t.Fatal("invalid or ambiguous root")
		}
	}

	for _, set := range [][]*x509.Certificate{{a, b}, {a, b, root()}, {a, b, root(), root()}} {
		var chains [][]*x509.Certificate
		for _, r := range set {
			chains = append(chains, []*x509.Certificate{leaf, r})
		}
		x, e := verifiedRoots(chains)
		slices.Reverse(chains)
		y, e2 := verifiedRoots(append(chains, chains[0]))
		if e != nil || e2 != nil || x.preferred != nil || y.preferred != nil || x.single != nil || y.single != nil || len(x.alternatives) != len(set) || !slices.Equal(x.alternatives, y.alternatives) {
			t.Fatal("unstable alternatives")
		}
	}
}

func TestDoHIsolatedRoot(t *testing.T) {
	// The server sends a cross-signed intermediate. Both roots verify on
	// Gonetik. Only the shorter path should be offered to the operator.
	issue := func(name string, ca bool, key ed25519.PrivateKey, parent *x509.Certificate, signer ed25519.PrivateKey) *x509.Certificate {
		t.Helper()
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, IsCA: ca}
		if ca {
			tmpl.KeyUsage = x509.KeyUsageCertSign
		} else {
			tmpl.DNSNames = []string{name}
		}
		if parent == nil {
			parent = tmpl
			signer = key
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), signer)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	key := func() ed25519.PrivateKey {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	ak, bk, ik := key(), key(), key()
	a, b := issue("A", true, ak, nil, nil), issue("B", true, bk, nil, nil)
	cross := issue("A", true, ak, b, bk)
	intermediate := issue("Issuer", true, ik, a, ak)
	const host = "dns.example.org"
	leaf := issue(host, false, key(), intermediate, ik)
	opts := x509.VerifyOptions{DNSName: host, Roots: x509.NewCertPool(), Intermediates: x509.NewCertPool()}
	opts.Roots.AddCert(a)
	opts.Roots.AddCert(b)
	opts.Intermediates.AddCert(intermediate)
	opts.Intermediates.AddCert(cross)
	chains, err := leaf.Verify(opts)
	if err != nil || len(chains) != 2 {
		t.Fatalf("expected two verified paths: %v, %d", err, len(chains))
	}
	state := tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf, intermediate, cross}, VerifiedChains: chains}
	for range 2 {
		roots, err := peerRoots(host, state)
		if err != nil || roots.preferred != a || roots.single != nil {
			t.Fatal("expected shortest verified path", err)
		}
		slices.Reverse(chains)
	}
	if r, _ := peerRoots("wrong.example.org", state); r.preferred != nil {
		t.Fatal("wrong hostname")
	}
	state.PeerCertificates = []*x509.Certificate{leaf}
	if r, _ := peerRoots(host, state); r.preferred != nil {
		t.Fatal("missing intermediate")
	}
	state.VerifiedChains = chains[:1]
	if _, err := peerRoots(host, state); err == nil {
		t.Fatal("single root without intermediate")
	}
}
