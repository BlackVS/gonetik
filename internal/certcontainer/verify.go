// Package certcontainer verifies the measured RouterOS DER PKCS12 profiles.
// It performs no I/O and returns neither private keys nor certificate subjects.
package certcontainer

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"sort"
)

const (
	MaxBytes        = 4 << 20
	maxNodes        = 4096
	maxDepth        = 16
	maxParsedBytes  = 32 << 20
	maxSafes        = 8
	maxBags         = 32
	maxCertificates = 16
	maxObjectBytes  = 64 << 10
	maxIterations   = 20000
	maxWork         = 100000
)

var (
	ErrInvalid       = errors.New("certificate container is invalid or cannot be authenticated")
	ErrLimit         = errors.New("certificate container exceeds verification limits")
	ErrUnsupported   = errors.New("certificate container encoding is unsupported")
	ErrIdentity      = errors.New("selected certificate identity is absent")
	ErrAmbiguous     = errors.New("certificate container has duplicate or ambiguous identities")
	ErrMissingKey    = errors.New("selected certificate private key is missing")
	ErrUnexpectedKey = errors.New("public-only certificate container contains a private key")
	ErrKeyMismatch   = errors.New("private key does not match the selected certificate")
)

type Mode uint8

const (
	PublicOnly Mode = iota + 1
	PrivateKeyRequired
)

type Identity struct {
	SHA256                [32]byte
	SPKISHA256            [32]byte
	BasicConstraintsKnown bool
	IsCA                  bool
	KeyCertSign           bool
}

// Report establishes recoverable identity/key content, not validity, trust,
// chain completeness, service bindings or safe use by a live service.
type Report struct {
	SizeBytes     int
	SHA256        [32]byte
	Selected      Identity
	Others        []Identity
	HasPrivateKey bool
	HasMAC        bool
}

type decoder struct {
	password                       string
	bmp                            []byte
	mode                           Mode
	nodes, parsedBytes, work, bags int
	mac                            bool
	certs                          []*x509.Certificate
	key                            []byte
	protectedKey                   bool
}

// Verify requires a previously selected DER SHA-256 identity and an explicit key
// mode. Passwords are bounded printable ASCII (the collector's generated form).
// Public-only input uses an empty password. Every error returns a zero Report.
func Verify(data []byte, password string, expected [32]byte, mode Mode) (Report, error) {
	if len(data) > MaxBytes || len(password) > 256 {
		return Report{}, ErrLimit
	}
	if len(data) == 0 || expected == ([32]byte{}) || (mode != PublicOnly && mode != PrivateKeyRequired) || (mode == PublicOnly && password != "") || (mode == PrivateKeyRequired && password == "") {
		return Report{}, ErrInvalid
	}
	for _, c := range []byte(password) {
		if c < 0x20 || c > 0x7e {
			return Report{}, ErrUnsupported
		}
	}
	d := &decoder{password: password, mode: mode, bmp: make([]byte, 2*len(password)+2)}
	for i := range len(password) {
		d.bmp[2*i+1] = password[i]
	}
	if err := d.read(data); err != nil {
		return Report{}, err
	}
	r, err := d.finish(expected)
	if err != nil {
		return Report{}, err
	}
	r.SizeBytes = len(data)
	r.SHA256 = sha256.Sum256(data)
	return r, nil
}

// Admit DER before typed parsing can allocate a slice or X.509 can parse a key.
// Octet/bit-string contents are opaque here; each nested DER payload is admitted
// explicitly at the format boundary that interprets it.
func (d *decoder) admit(data []byte) error {
	if len(data) > maxParsedBytes-d.parsedBytes {
		return ErrLimit
	}
	d.parsedBytes += len(data)
	var walk func([]byte, int) error
	walk = func(b []byte, depth int) error {
		if depth > maxDepth {
			return ErrLimit
		}
		for len(b) > 0 {
			d.nodes++
			if d.nodes > maxNodes {
				return ErrLimit
			}
			var v asn1.RawValue
			rest, e := asn1.Unmarshal(b, &v)
			if e != nil {
				return ErrInvalid
			}
			if v.Class == 0 && ((v.Tag == asn1.TagInteger && len(v.Bytes) > 513) || (v.Tag == asn1.TagOID && len(v.Bytes) > 64)) {
				return ErrLimit
			}
			if v.IsCompound {
				if e := walk(v.Bytes, depth+1); e != nil {
					return e
				}
			}
			b = rest
		}
		return nil
	}
	return walk(data, 0)
}

func one(data []byte) (asn1.RawValue, error) {
	var v asn1.RawValue
	rest, e := asn1.Unmarshal(data, &v)
	if e != nil || len(rest) != 0 {
		return v, ErrInvalid
	}
	return v, nil
}
func tag(v asn1.RawValue, t int) bool { return v.Class == 0 && v.Tag == t }
func octets(v asn1.RawValue) ([]byte, error) {
	if !tag(v, asn1.TagOctetString) || v.IsCompound {
		return nil, ErrInvalid
	}
	return v.Bytes, nil
}
func explicit(v asn1.RawValue) (asn1.RawValue, error) {
	if v.Class != 2 || v.Tag != 0 || !v.IsCompound {
		return asn1.RawValue{}, ErrInvalid
	}
	return one(v.Bytes)
}
func number(v asn1.RawValue) (int, error) {
	var n int
	if !tag(v, asn1.TagInteger) {
		return 0, ErrInvalid
	}
	if _, e := asn1.Unmarshal(v.FullBytes, &n); e != nil {
		return 0, ErrInvalid
	}
	return n, nil
}
func oid(v asn1.RawValue) (string, error) {
	var id asn1.ObjectIdentifier
	if !tag(v, asn1.TagOID) {
		return "", ErrInvalid
	}
	if _, e := asn1.Unmarshal(v.FullBytes, &id); e != nil {
		return "", ErrInvalid
	}
	return id.String(), nil
}
func nullOrAbsent(fields []asn1.RawValue) bool {
	return len(fields) == 1 || (len(fields) == 2 && tag(fields[1], asn1.TagNull) && !fields[1].IsCompound && len(fields[1].Bytes) == 0)
}
func (d *decoder) sequence(data []byte, min, max int) ([]asn1.RawValue, error) {
	if e := d.admit(data); e != nil {
		return nil, e
	}
	v, e := one(data)
	if e != nil || !tag(v, asn1.TagSequence) || !v.IsCompound {
		return nil, ErrInvalid
	}
	var fields []asn1.RawValue
	for b := v.Bytes; len(b) > 0; {
		if len(fields) == max {
			return nil, ErrLimit
		}
		var f asn1.RawValue
		rest, e := asn1.Unmarshal(b, &f)
		if e != nil {
			return nil, ErrInvalid
		}
		fields = append(fields, f)
		b = rest
	}
	if len(fields) < min {
		return nil, ErrInvalid
	}
	return fields, nil
}

const (
	oidData           = "1.2.840.113549.1.7.1"
	oidEncryptedData  = "1.2.840.113549.1.7.6"
	oidCertBag        = "1.2.840.113549.1.12.10.1.3"
	oidKeyBag         = "1.2.840.113549.1.12.10.1.1"
	oidShroudedKeyBag = "1.2.840.113549.1.12.10.1.2"
	oidX509           = "1.2.840.113549.1.9.22.1"
)

func (d *decoder) content(data []byte) (string, asn1.RawValue, error) {
	f, e := d.sequence(data, 2, 2)
	if e != nil {
		return "", asn1.RawValue{}, e
	}
	id, e := oid(f[0])
	if e != nil {
		return "", asn1.RawValue{}, e
	}
	v, e := explicit(f[1])
	return id, v, e
}
func (d *decoder) read(data []byte) error {
	f, e := d.sequence(data, 2, 3)
	if e != nil {
		return e
	}
	version, e := number(f[0])
	if e != nil {
		return e
	}
	if version != 3 {
		return ErrUnsupported
	}
	id, value, e := d.content(f[1].FullBytes)
	if e != nil {
		return e
	}
	if id != oidData {
		return ErrUnsupported
	}
	auth, e := octets(value)
	if e != nil {
		return e
	}
	if len(f) == 3 {
		if e := d.verifyMAC(f[2].FullBytes, auth); e != nil {
			return e
		}
		d.mac = true
	}
	safes, e := d.sequence(auth, 1, maxSafes)
	if e != nil {
		return e
	}
	for _, safe := range safes {
		id, value, e := d.content(safe.FullBytes)
		if e != nil {
			return e
		}
		var raw []byte
		encrypted := false
		switch id {
		case oidData:
			raw, e = octets(value)
		case oidEncryptedData:
			if !d.mac {
				return ErrInvalid
			}
			encrypted = true
			raw, e = d.encryptedSafe(value.FullBytes)
		default:
			return ErrUnsupported
		}
		if e != nil {
			return e
		}
		if e = d.safeBags(raw, encrypted); e != nil {
			return e
		}
	}
	return nil
}
func (d *decoder) encryptedSafe(data []byte) ([]byte, error) {
	f, e := d.sequence(data, 2, 2)
	if e != nil {
		return nil, e
	}
	version, e := number(f[0])
	if e != nil || version != 0 {
		return nil, ErrUnsupported
	}
	f, e = d.sequence(f[1].FullBytes, 3, 3)
	if e != nil {
		return nil, e
	}
	id, e := oid(f[0])
	if e != nil {
		return nil, e
	}
	if id != oidData {
		return nil, ErrUnsupported
	}
	v := f[2]
	if v.Class != 2 || v.Tag != 0 || v.IsCompound {
		return nil, ErrUnsupported
	}
	return d.decrypt(f[1].FullBytes, v.Bytes)
}
func (d *decoder) safeBags(data []byte, encrypted bool) error {
	bags, e := d.sequence(data, 1, maxBags)
	if e != nil {
		return e
	}
	for _, bag := range bags {
		d.bags++
		if d.bags > maxBags {
			return ErrLimit
		}
		f, e := d.sequence(bag.FullBytes, 2, 3)
		if e != nil {
			return e
		}
		if len(f) == 3 {
			if !tag(f[2], asn1.TagSet) || !f[2].IsCompound {
				return ErrInvalid
			}
			if len(f[2].Bytes) > 4096 {
				return ErrLimit
			}
		}
		id, e := oid(f[0])
		if e != nil {
			return e
		}
		v, e := explicit(f[1])
		if e != nil {
			return e
		}
		switch id {
		case oidCertBag:
			if e = d.certificate(v.FullBytes); e != nil {
				return e
			}
		case oidKeyBag, oidShroudedKeyBag:
			if d.mode == PublicOnly {
				return ErrUnexpectedKey
			}
			if d.key != nil {
				return ErrAmbiguous
			}
			if !d.mac {
				return ErrInvalid
			}
			key := v.FullBytes
			keyEncrypted := encrypted
			if id == oidShroudedKeyBag {
				f, e := d.sequence(key, 2, 2)
				if e != nil {
					return e
				}
				ciphertext, e := octets(f[1])
				if e != nil {
					return e
				}
				key, e = d.decrypt(f[0].FullBytes, ciphertext)
				if e != nil {
					return e
				}
				keyEncrypted = true
			}
			if !keyEncrypted {
				return ErrInvalid
			}
			if len(key) > maxObjectBytes {
				return ErrLimit
			}
			d.key = key
			d.protectedKey = true
		default:
			return ErrUnsupported
		}
	}
	return nil
}
func (d *decoder) certificate(data []byte) error {
	if len(d.certs) == maxCertificates {
		return ErrLimit
	}
	f, e := d.sequence(data, 2, 2)
	if e != nil {
		return e
	}
	id, e := oid(f[0])
	if e != nil {
		return e
	}
	if id != oidX509 {
		return ErrUnsupported
	}
	v, e := explicit(f[1])
	if e != nil {
		return e
	}
	der, e := octets(v)
	if e != nil {
		return e
	}
	if len(der) > maxObjectBytes {
		return ErrLimit
	}
	if e = d.admit(der); e != nil {
		return e
	}
	c, e := x509.ParseCertificate(der)
	if e != nil {
		return ErrInvalid
	}
	if !supportedPublicKey(c.PublicKey) {
		return ErrUnsupported
	}
	d.certs = append(d.certs, c)
	return nil
}
func supportedPublicKey(key any) bool {
	switch k := key.(type) {
	case *rsa.PublicKey:
		return k.N.BitLen() >= 2048 && k.N.BitLen() <= 4096 && k.E >= 3
	case *ecdsa.PublicKey:
		return k.Curve.Params().BitSize == 256 || k.Curve.Params().BitSize == 384 || k.Curve.Params().BitSize == 521
	}
	return false
}
func (d *decoder) finish(expected [32]byte) (Report, error) {
	r := Report{HasMAC: d.mac}
	seen := map[[32]byte]bool{}
	var selected *x509.Certificate
	for _, c := range d.certs {
		identity := Identity{SHA256: sha256.Sum256(c.Raw), SPKISHA256: sha256.Sum256(c.RawSubjectPublicKeyInfo), BasicConstraintsKnown: c.BasicConstraintsValid, IsCA: c.IsCA, KeyCertSign: c.KeyUsage&x509.KeyUsageCertSign != 0}
		if seen[identity.SHA256] {
			return Report{}, ErrAmbiguous
		}
		seen[identity.SHA256] = true
		if identity.SHA256 == expected {
			selected = c
			r.Selected = identity
		} else {
			r.Others = append(r.Others, identity)
		}
	}
	if selected == nil {
		return Report{}, ErrIdentity
	}
	if d.mode == PrivateKeyRequired {
		if d.key == nil {
			return Report{}, ErrMissingKey
		}
		if !d.mac || !d.protectedKey {
			return Report{}, ErrInvalid
		}
		// PKCS8 wraps another ASN.1 private-key object in an OCTET STRING.
		f, e := d.sequence(d.key, 3, 3)
		if e != nil {
			return Report{}, e
		}
		inner, e := octets(f[2])
		if e != nil {
			return Report{}, e
		}
		if e = d.admit(inner); e != nil {
			return Report{}, e
		}
		algorithm, e := d.sequence(f[1].FullBytes, 1, 2)
		if e != nil {
			return Report{}, e
		}
		id, e := oid(algorithm[0])
		if e != nil {
			return Report{}, e
		}
		switch id {
		case "1.2.840.113549.1.1.1":
			if !nullOrAbsent(algorithm) {
				return Report{}, ErrUnsupported
			}
			// Reject multiprime keys before the RSA parser performs arithmetic.
			parts, e := d.sequence(inner, 9, 9)
			if e != nil {
				return Report{}, e
			}
			version, e := number(parts[0])
			if e != nil || version != 0 {
				return Report{}, ErrUnsupported
			}
		case "1.2.840.10045.2.1":
			if len(algorithm) != 2 {
				return Report{}, ErrUnsupported
			}
			curve, e := oid(algorithm[1])
			if e != nil {
				return Report{}, e
			}
			if curve != "1.2.840.10045.3.1.7" && curve != "1.3.132.0.34" && curve != "1.3.132.0.35" {
				return Report{}, ErrUnsupported
			}
		default:
			return Report{}, ErrUnsupported
		}
		key, e := x509.ParsePKCS8PrivateKey(d.key)
		if e != nil {
			return Report{}, ErrInvalid
		}
		signer, ok := key.(crypto.Signer)
		if !ok || !supportedPublicKey(signer.Public()) {
			return Report{}, ErrUnsupported
		}
		spki, e := x509.MarshalPKIXPublicKey(signer.Public())
		if e != nil {
			return Report{}, ErrInvalid
		}
		if !bytes.Equal(spki, selected.RawSubjectPublicKeyInfo) {
			return Report{}, ErrKeyMismatch
		}
		r.HasPrivateKey = true
	}
	sort.Slice(r.Others, func(i, j int) bool { return bytes.Compare(r.Others[i].SHA256[:], r.Others[j].SHA256[:]) < 0 })
	return r, nil
}
