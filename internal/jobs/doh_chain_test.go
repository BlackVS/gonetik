package jobs

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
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
		if e != nil || e2 != nil || x.single != nil || y.single != nil || len(x.alternatives) != len(set) || !slices.Equal(x.alternatives, y.alternatives) {
			t.Fatal("unstable alternatives")
		}
	}
}
