package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func installTestOptions() installOptions {
	return installOptions{URL: "https://gonetik.example.test", Listen: "127.0.0.1:443", Admin: "admin", TLS: "self-signed"}
}

func TestInstallCertificateModes(t *testing.T) {
	now := time.Now()
	for _, host := range []string{"gonetik.example.test", "127.0.0.1", "[::1]"} {
		o := installTestOptions()
		o.URL = "https://" + host
		p, err := prepareInstall(o, now)
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(p.cert)
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.VerifyHostname(strings.Trim(host, "[]")); err != nil {
			t.Fatal(err)
		}
		if c.NotAfter.Sub(now) < 364*24*time.Hour {
			t.Fatal("self-signed validity too short")
		}
		var out bytes.Buffer
		printInstallPlan(&out, p)
		if !strings.Contains(out.String(), p.URL) || strings.Contains(out.String(), string(p.key)) {
			t.Fatal("plan missing URL or leaking private key")
		}
	}
	ca, cert, key := installTestChain(t, now)
	dir := t.TempDir()
	for name, data := range map[string][]byte{"ca.pem": ca, "cert.pem": cert, "key.pem": key} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	o := installTestOptions()
	o.TLS = "provided"
	o.CA = filepath.Join(dir, "ca.pem")
	o.Cert = filepath.Join(dir, "cert.pem")
	o.Key = filepath.Join(dir, "key.pem")
	if _, err := prepareInstall(o, now); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*installOptions){
		"wrong hostname": func(o *installOptions) { o.URL = "https://wrong.example.test" },
		"missing CA":     func(o *installOptions) { o.CA = "" },
		"missing key":    func(o *installOptions) { o.Key = "" },
		"non PEM":        func(o *installOptions) { o.Key = o.Cert },
	} {
		t.Run(name, func(t *testing.T) {
			bad := o
			mutate(&bad)
			if _, err := prepareInstall(bad, now); err == nil {
				t.Fatal("accepted invalid supplied TLS")
			}
		})
	}
	if _, err := prepareInstall(o, now.Add(48*time.Hour)); err == nil {
		t.Fatal("accepted expired leaf")
	}
	_, otherKey, err := installSelfSigned("gonetik.example.test", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(o.Key, otherKey, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := prepareInstall(o, now); err == nil {
		t.Fatal("accepted mismatched key")
	}
}

func installTestChain(t *testing.T, now time.Time) ([]byte, []byte, []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Installer test CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(72 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{"gonetik.example.test"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

func TestInstallRejectsInputs(t *testing.T) {
	for name, mutate := range map[string]func(*installOptions){
		"http":            func(o *installOptions) { o.URL = "http://gonetik.example.test" },
		"credentials":     func(o *installOptions) { o.URL = "https://admin:secret@gonetik.example.test" },
		"query":           func(o *installOptions) { o.URL += "?x=1" },
		"path":            func(o *installOptions) { o.URL += "/ui" },
		"fragment":        func(o *installOptions) { o.URL += "#x" },
		"missing listen":  func(o *installOptions) { o.Listen = "" },
		"listen DNS":      func(o *installOptions) { o.Listen = "localhost:443" },
		"port mismatch":   func(o *installOptions) { o.Listen = "127.0.0.1:9443" },
		"bad port":        func(o *installOptions) { o.Listen = "127.0.0.1:65536" },
		"admin option":    func(o *installOptions) { o.Admin = "--evil" },
		"admin newline":   func(o *installOptions) { o.Admin = "admin\nfoo" },
		"no TLS choice":   func(o *installOptions) { o.TLS = "" },
		"conflicting TLS": func(o *installOptions) { o.Cert = "/tmp/cert.pem" },
	} {
		t.Run(name, func(t *testing.T) {
			o := installTestOptions()
			mutate(&o)
			if _, err := prepareInstall(o, time.Now()); err == nil {
				t.Fatal("accepted invalid input")
			}
		})
	}
}

func TestInstallPasswordStdin(t *testing.T) {
	for _, password := range []string{"sufficient-test-password", " spaces preserved "} {
		var out bytes.Buffer
		got, err := installPassword(strings.NewReader(password+"\n"), &out, true)
		if err != nil || string(got) != password || out.Len() != 0 {
			t.Fatalf("password parsing failed or emitted output: %v", err)
		}
	}
	for _, password := range []string{"short", strings.Repeat("x", 1025), "invalid\x00secret"} {
		var out bytes.Buffer
		if _, err := installPassword(strings.NewReader(password), &out, true); err == nil {
			t.Fatal("invalid password accepted")
		}
		if out.Len() != 0 {
			t.Fatal("password leaked")
		}
	}
}

func TestInstallPEMSizeAndType(t *testing.T) {
	dir := t.TempDir()
	if _, err := readInstallPEM(dir); err == nil {
		t.Fatal("directory accepted")
	}
	p := filepath.Join(dir, "large.pem")
	if err := os.WriteFile(p, bytes.Repeat([]byte{'x'}, (1<<20)+1), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readInstallPEM(p); err == nil {
		t.Fatal("oversized file accepted")
	}
}

func TestInstallWebUpdaterOptIn(t *testing.T) {
	flag := installCmd().Flags().Lookup("enable-web")
	if flag == nil || flag.DefValue != "false" {
		t.Fatal("web upgrades must default to disabled")
	}
	for _, enabled := range []bool{false, true} {
		opts := installTestOptions()
		opts.EnableWeb = enabled
		plan, err := prepareInstall(opts, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		var output bytes.Buffer
		printInstallPlan(&output, plan)
		if strings.Contains(output.String(), "gonetik-updater.service (root)") != enabled ||
			strings.Contains(output.String(), "gonetik-updater.socket") != enabled ||
			strings.Contains(output.String(), "Web upgrades: disabled.") == enabled {
			t.Fatalf("unexpected plan for enable-web=%t: %s", enabled, output.String())
		}
	}
}
