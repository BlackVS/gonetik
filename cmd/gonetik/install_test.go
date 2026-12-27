package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/edition"
)

func installTestOptions() installOptions {
	return installOptions{URL: "https://gonetik.example.test", Listen: "127.0.0.1:443", Admin: "admin", TLS: "self-signed"}
}

func TestCommunityInstallRejectsTLSBeforeSetup(t *testing.T) {
	if edition.Current().Name != "community" {
		t.Skip("Community installer policy")
	}
	for _, mode := range []string{"provided", "letsencrypt", "unknown-mode"} {
		for _, flags := range [][]string{nil, {"--dry-run"}, {"--headless"}} {
			cmd := installCmd()
			var out bytes.Buffer
			cmd.SetOut(&out)
			args := append([]string{"--tls", mode}, flags...)
			if err := cmd.ParseFlags(args); err != nil {
				t.Fatal(err)
			}
			err := cmd.RunE(cmd, nil)
			if err == nil || !strings.Contains(err.Error(), "--tls self-signed") ||
				!strings.Contains(err.Error(), "Home or Pro") || strings.Contains(err.Error(), "unknown-mode") || out.Len() != 0 {
				t.Errorf("%v: expected immediate Community TLS guidance, got %v and output %q", args, err, out.String())
			}
		}
	}
}

func TestInstallSelfSignedIdentity(t *testing.T) {
	now := time.Now()
	for _, host := range []string{"Router.Example.test", "localhost", "192.0.2.7", "[::1]", "[2001:0db8:0000::0001]"} {
		t.Run(host, func(t *testing.T) {
			o := installTestOptions()
			o.URL = "https://" + host
			p, err := prepareInstall(o, now)
			if err != nil {
				t.Fatal(err)
			}
			block, rest := pem.Decode(p.cert)
			if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
				t.Fatal("expected a single certificate")
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			if cert.IsCA || cert.VerifyHostname(strings.Trim(host, "[]")) != nil || cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) != nil {
				t.Fatal("unexpected self-signed identity")
			}
			if len(cert.DNSNames)+len(cert.IPAddresses) != 1 || cert.NotAfter.Before(now.AddDate(1, 0, 0).Add(-time.Second)) || cert.NotAfter.After(time.Now().AddDate(1, 0, 0).Add(time.Minute)) {
				t.Fatal("unexpected names or validity")
			}
			digest := sha256.Sum256(cert.Raw)
			if p.fingerprint != hex.EncodeToString(digest[:]) {
				t.Fatal("wrong fingerprint")
			}
			key, _ := pem.Decode(p.key)
			if key == nil || key.Type != "PRIVATE KEY" {
				t.Fatal("expected PKCS#8")
			}
			k, err := x509.ParsePKCS8PrivateKey(key.Bytes)
			ec, ok := k.(*ecdsa.PrivateKey)
			if err != nil || !ok || ec.Curve != elliptic.P256() || !ec.PublicKey.Equal(cert.PublicKey) {
				t.Fatal("wrong key")
			}
			second, err := prepareInstall(o, now)
			if err != nil || second.fingerprint == p.fingerprint || bytes.Equal(second.key, p.key) {
				t.Fatal("expected fresh key and certificate")
			}
		})
	}
	for _, host := range []string{"invalid-.example", "a.-invalid", strings.Repeat("a", 64) + ".test", "127.1", "0127.0.0.1", "0x7f.1", "[::ffff:192.0.2.1]", "[fe80::1%25eth0]"} {
		o := installTestOptions()
		o.URL = "https://" + host
		if p, err := prepareInstall(o, now); err == nil || p != nil {
			t.Errorf("accepted ambiguous host %q", host)
		}
	}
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

func TestCommunityWebDefaults(t *testing.T) {
	previous := releasePublicKey
	defer func() { releasePublicKey = previous }()
	for _, key := range []string{"", "invalid", base64.StdEncoding.EncodeToString(make([]byte, 32))} {
		releasePublicKey = key
		cmd := installCmd()
		want := key != "" && key != "invalid" && edition.Current().Name == "community"
		got, err := cmd.Flags().GetBool("enable-web")
		if err != nil || got != want {
			t.Fatalf("default %v want %v, %v", got, want, err)
		}
		for _, v := range []string{"false", "true"} {
			if err := cmd.ParseFlags([]string{"--headless", "--enable-web=" + v}); err != nil {
				t.Fatal(err)
			}
			if got, err := cmd.Flags().GetBool("enable-web"); err != nil || got != (v == "true") {
				t.Fatal("explicit flag ignored")
			}
		}
		var b bytes.Buffer
		printInstallPlan(&b, &installPlan{installOptions: installOptions{quick: true, EnableWeb: want}})
		if strings.Contains(b.String(), "gonetik-updater.socket") != want || strings.Contains(b.String(), "Community on GitHub") != want {
			t.Fatal(b.String())
		}
	}
}

func TestInstallWebUpdaterOptIn(t *testing.T) {
	old := releasePublicKey
	releasePublicKey = ""
	defer func() { releasePublicKey = old }()
	flag := installCmd().Flags().Lookup("enable-web")
	if flag == nil || flag.DefValue != "false" {
		t.Fatal("web upgrades must default to disabled without a key")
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

func TestInstallDefaultSelection(t *testing.T) {
	for _, tt := range []struct {
		ips         []string
		answers     []string
		url, listen string
	}{
		{[]string{"192.168.1.7"}, nil, "https://192.168.1.7", "192.168.1.7:443"},
		{[]string{"10.1.2.3", "fd00::7"}, []string{"", "3", "-1", "2"}, "https://[fd00::7]", "[fd00::7]:443"},
	} {
		var o installOptions
		var out bytes.Buffer
		err := installDefault(&out, &o, tt.ips, func(string, string) (string, error) {
			if len(tt.answers) == 0 {
				t.Fatal("unexpected prompt")
			}
			a := tt.answers[0]
			tt.answers = tt.answers[1:]
			return a, nil
		})
		if err != nil || o.URL != tt.url || o.Listen != tt.listen || o.Admin != "admin" || o.TLS != "self-signed" || o.EnableWeb || !o.quick || len(tt.answers) != 0 {
			t.Fatalf("defaults: %+v, %v", o, err)
		}
		p, err := prepareInstall(o, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		printInstallPlan(&out, p)
		for _, part := range []string{tt.url, "HSTS", "Web upgrades", "disabled"} {
			if !strings.Contains(out.String(), part) {
				t.Errorf("missing %q in %q", part, out.String())
			}
		}
	}
	if installDefault(&bytes.Buffer{}, &installOptions{}, nil, nil) == nil {
		t.Error("accepted no addresses")
	}
}

func TestInstallExportLeafOnly(t *testing.T) {
	p, err := prepareInstall(installTestOptions(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var out, diag bytes.Buffer
	data := append(append([]byte{}, p.cert...), p.key...)
	if err := writePublicLeaf(&out, &diag, data, p.fingerprint); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Bytes(), p.cert) || !strings.Contains(diag.String(), p.fingerprint) || strings.Contains(diag.String(), "PRIVATE") {
		t.Fatal("incorrect public export")
	}
	for _, bad := range [][]byte{data, p.key, []byte("broken")} {
		out.Reset()
		if writePublicLeaf(&out, &diag, bad, strings.Repeat("0", 64)) == nil || out.Len() > 0 {
			t.Error("exported invalid or mismatched certificate")
		}
	}
}
