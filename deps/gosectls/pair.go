// Package gosectls verifies and serves one TLS identity per profile.
// It starts no workers. The caller owns storage, scheduling and delivery.
package gosectls

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net/netip"
	"strings"
	"time"
)

const MaxPEM = 1 << 20

var (
	ErrHost        = errors.New("invalid DNS name or IP")
	ErrPair        = errors.New("invalid certificate or key material")
	ErrTrust       = errors.New("certificate verification failed")
	ErrFingerprint = errors.New("certificate fingerprint mismatch")
)

type VerifyOptions struct {
	Host       string
	Roots      *x509.CertPool // nil selects system roots
	SelfSigned bool           // explicit local trust for exactly one self-signed certificate
}

type Info struct {
	Host, Issuer, SHA256 string
	DNSNames, IPs        []string
	// NotBefore and NotAfter bound the entire served chain.
	NotBefore, NotAfter         time.Time
	LeafNotBefore, LeafNotAfter time.Time
	SelfSigned                  bool
}

// Pair owns a verified snapshot. Never log material returned by PrivatePEM.
type Pair struct {
	// fmt skips String on unexported fields and can follow a pointer to
	// a struct when reporting a bad verb. It cannot inspect a closure's
	// captured values. Only trusted operations invoke this accessor.
	certificate func() *tls.Certificate
	host        string
	self        bool
	start, end  time.Time
}

// Value receivers also protect a Pair copied or dereferenced before logging.
func (Pair) String() string     { return "[TLS pair]" }
func (p Pair) GoString() string { return p.String() }

func numericLabel(label string) bool {
	if strings.HasPrefix(label, "0x") || strings.HasPrefix(label, "0X") {
		return len(label) > 2 && strings.Trim(label[2:], "0123456789abcdefABCDEF") == ""
	}
	return strings.Trim(label, "0123456789") == ""
}

func NormalizeHost(host string) (string, error) {
	if ip, e := netip.ParseAddr(host); e == nil {
		if ip.Zone() != "" || ip.String() != host || ip.Is4In6() {
			return "", ErrHost
		}
		return host, nil
	}
	if len(host) > 253 {
		return "", ErrHost
	}
	// Canonical IPs returned above. Do not reinterpret abbreviated, padded
	// or hexadecimal numeric addresses as DNS names.
	allNumeric := true
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", ErrHost
		}
		allNumeric = allNumeric && numericLabel(label)
		for _, c := range label {
			if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", ErrHost
			}
		}
	}
	if allNumeric {
		return "", ErrHost
	}
	return strings.ToLower(host), nil
}

// Decode exactly one block at a time. pem.Decode alone skips bad prefixes.
func blocks(data []byte) (out []*pem.Block) {
	if len(data) > MaxPEM {
		return nil
	}
	data = bytes.Trim(data, " \r\n\t")
	for len(data) > 0 {
		if !bytes.HasPrefix(data, []byte("-----BEGIN ")) {
			return nil
		}
		b, rest := pem.Decode(data)
		if b == nil || len(b.Headers) != 0 || bytes.Count(data[:len(data)-len(rest)], []byte("-----BEGIN ")) != 1 {
			return nil
		}
		out = append(out, b)
		data = bytes.Trim(rest, " \r\n\t")
	}
	return
}

func ParsePEM(chain, key []byte, o VerifyOptions) (*Pair, error) {
	host, e := NormalizeHost(o.Host)
	if e != nil {
		return nil, e
	}
	certs, keys := blocks(chain), blocks(key)
	if len(certs) == 0 || len(keys) != 1 {
		return nil, ErrPair
	}
	switch keys[0].Type {
	case "PRIVATE KEY", "EC PRIVATE KEY", "RSA PRIVATE KEY":
	default:
		return nil, ErrPair
	}
	for _, b := range certs {
		if b.Type != "CERTIFICATE" {
			return nil, ErrPair
		}
	}
	pair, e := tls.X509KeyPair(chain, key)
	if e != nil {
		return nil, ErrPair
	}
	leaf, e := x509.ParseCertificate(pair.Certificate[0])
	if e != nil || leaf.IsCA {
		return nil, ErrPair
	}
	pair.Leaf = leaf
	opts := x509.VerifyOptions{DNSName: host, Roots: o.Roots, Intermediates: x509.NewCertPool()}
	if o.SelfSigned {
		if o.Roots != nil || len(certs) != 1 || !bytes.Equal(leaf.RawIssuer, leaf.RawSubject) || leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) != nil {
			return nil, ErrTrust
		}
		opts.Roots = x509.NewCertPool()
		opts.Roots.AddCert(leaf)
	}
	start, end := leaf.NotBefore, leaf.NotAfter
	prev := leaf
	for _, der := range pair.Certificate[1:] {
		ca, err := x509.ParseCertificate(der)
		if err != nil || !bytes.Equal(prev.RawIssuer, ca.RawSubject) || prev.CheckSignatureFrom(ca) != nil {
			return nil, ErrTrust
		}
		opts.Intermediates.AddCert(ca)
		if ca.NotBefore.After(start) {
			start = ca.NotBefore
		}
		if ca.NotAfter.Before(end) {
			end = ca.NotAfter
		}
		prev = ca
	}
	if _, e = leaf.Verify(opts); e != nil {
		return nil, ErrTrust
	}
	p := &Pair{certificate: func() *tls.Certificate { return &pair }, host: host, self: o.SelfSigned, start: start, end: end}
	if !p.usable(time.Now()) {
		return nil, ErrTrust
	}
	return p, nil
}

func (p *Pair) Info() Info {
	if p == nil || p.certificate == nil {
		return Info{}
	}
	c := p.certificate().Leaf
	sum := sha256.Sum256(c.Raw)
	i := Info{Host: p.host, Issuer: c.Issuer.String(), SHA256: hex.EncodeToString(sum[:]), DNSNames: append([]string(nil), c.DNSNames...), NotBefore: p.start, NotAfter: p.end, LeafNotBefore: c.NotBefore, LeafNotAfter: c.NotAfter, SelfSigned: p.self}
	for _, ip := range c.IPAddresses {
		i.IPs = append(i.IPs, ip.String())
	}
	return i
}

func (p *Pair) ExportCertificatePEM() ([]byte, error) {
	if p == nil || p.certificate == nil {
		return nil, ErrPair
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.certificate().Leaf.Raw}), nil
}
func (p *Pair) ExportCertificatePEMWithFingerprint(expected string) ([]byte, error) {
	if len(expected) != 64 || !strings.EqualFold(expected, p.Info().SHA256) {
		return nil, ErrFingerprint
	}
	return p.ExportCertificatePEM()
}

// PrivatePEM is only for the trusted storage owner. It includes the private key.
func (p *Pair) PrivatePEM() (chain, key []byte, err error) {
	if p == nil || p.certificate == nil {
		return nil, nil, ErrPair
	}
	cert := p.certificate()
	der, e := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if e != nil {
		return nil, nil, ErrPair
	}
	for _, c := range cert.Certificate {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c})...)
	}
	return chain, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}
