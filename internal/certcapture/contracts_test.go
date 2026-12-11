package certcapture

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/certcontainer"
	"github.com/BlackVS/gonetik/internal/secret"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, e := os.ReadFile("../certcontainer/testdata/" + name)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func binding() Binding { return Binding{DeviceID: 7, InstanceID: strings.Repeat("a", 32)} }
func mustIntent(t *testing.T, b Binding, s Selection) *Intent {
	t.Helper()
	i, e := NewIntent(b, s)
	if e != nil {
		t.Fatal(e)
	}
	return i
}

func TestIntentGenerationAndBinding(t *testing.T) {
	pin := sha256.Sum256(fixture(t, "rsa.der"))
	s := Selection{SHA256: pin, Mode: certcontainer.PrivateKeyRequired}
	seen := map[string]bool{}
	for range 16 {
		i := mustIntent(t, binding(), s)
		m := i.Metadata()
		pass, e := i.Password()
		if e != nil || len(pass) != 64 {
			t.Fatal("private password missing")
		}
		if _, e = hex.DecodeString(pass); e != nil {
			t.Fatal("password not hex")
		}
		if !canonicalID(m.OperationID) || seen[m.OperationID] || seen[pass] {
			t.Fatal("operation/password reused")
		}
		seen[m.OperationID] = true
		seen[pass] = true
		if m.BlobID != m.OperationID || m.ArtifactName != "gonetik-cert-"+m.OperationID+"-artifact.p12" || m.ProbeName != "gonetik-cert-"+m.OperationID+"-probe.p12" {
			t.Fatal("unexpected owned names")
		}
		aad, e := i.PasswordAAD()
		if e != nil {
			t.Fatal(e)
		}
		expected := "certificate-capture-password-v1:7:" + binding().InstanceID + ":" + m.OperationID
		if string(aad) != expected {
			t.Fatal("AAD binding changed")
		}
		aad[0] ^= 1
		again, _ := i.PasswordAAD()
		if string(again) != expected {
			t.Fatal("AAD aliases internal state")
		}
		m.Binding.DeviceID = 99
		if i.Metadata().Binding.DeviceID != 7 {
			t.Fatal("metadata aliases intent")
		}
	}
	public := mustIntent(t, binding(), Selection{SHA256: pin, Mode: certcontainer.PublicOnly})
	p, e := public.Password()
	if e != nil || p != "" || public.Metadata().ProbeName != "" {
		t.Fatal("public-only secret/probe created")
	}
	if _, e = public.PasswordAAD(); !errors.Is(e, ErrInvalid) {
		t.Fatal("public password sealing permitted")
	}
	for _, bad := range []Binding{{}, {DeviceID: 1, InstanceID: "x"}, {DeviceID: 1, InstanceID: strings.Repeat("A", 32)}} {
		if _, e := NewIntent(bad, s); !errors.Is(e, ErrInvalid) {
			t.Fatal("noncanonical binding accepted")
		}
	}
	for _, bad := range []Selection{{}, {SHA256: pin}, {SHA256: pin, Mode: certcontainer.PublicOnly, AllowPrivateCA: true}, {SHA256: pin, Mode: 3}} {
		if _, e := NewIntent(binding(), bad); !errors.Is(e, ErrInvalid) {
			t.Fatal("implicit/invalid selection accepted")
		}
	}
}

func publicContainer(t *testing.T, der []byte) []byte {
	t.Helper()
	marshal := func(v any) []byte {
		b, e := asn1.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	wrap := func(id asn1.ObjectIdentifier, data []byte) []byte {
		return marshal(struct {
			ID    asn1.ObjectIdentifier
			Value asn1.RawValue
		}{id, asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: data}})
	}
	cert := wrap(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 22, 1}, marshal(der))
	bag := wrap(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 3}, cert)
	var value asn1.RawValue
	_, _ = asn1.Unmarshal(bag, &value)
	bags := marshal([]asn1.RawValue{value})
	safe := wrap(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}, marshal(bags))
	_, _ = asn1.Unmarshal(safe, &value)
	safes := marshal([]asn1.RawValue{value})
	auth := wrap(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}, marshal(safes))
	_, _ = asn1.Unmarshal(auth, &value)
	return marshal(struct {
		Version int
		Auth    asn1.RawValue
	}{3, value})
}
func constrainedLeaf(t *testing.T, signing bool) []byte {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "capture-test.invalid"}, NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1, 0), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature}
	if signing {
		c.KeyUsage |= x509.KeyUsageCertSign
	}
	der, e := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	return der
}

func TestPublicProofPrivateAuthorityGate(t *testing.T) {
	leaf := constrainedLeaf(t, false)
	signer := constrainedLeaf(t, true)
	knownLeaf := publicContainer(t, leaf)
	for _, tc := range []struct {
		name      string
		der, data []byte
		reported  ReportedAuthority
		allow     bool
		want      error
	}{
		{"known-leaf", leaf, knownLeaf, AuthorityUnknown, false, nil},
		{"reported-ca", leaf, knownLeaf, AuthorityYes, false, ErrPrivateCA},
		{"key-signing-leaf", signer, publicContainer(t, signer), AuthorityNo, false, ErrPrivateCA},
		{"verified-ca", fixture(t, "ca.der"), publicContainer(t, fixture(t, "ca.der")), AuthorityNo, false, ErrPrivateCA},
		{"approved-ca", fixture(t, "ca.der"), publicContainer(t, fixture(t, "ca.der")), AuthorityUnknown, true, nil},
		{"unknown-constraints", fixture(t, "rsa.der"), fixture(t, "rsa-public-modern.p12"), AuthorityNo, false, ErrPrivateCA},
		{"approved-unknown", fixture(t, "rsa.der"), fixture(t, "rsa-public-modern.p12"), AuthorityUnknown, true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i := mustIntent(t, binding(), Selection{SHA256: sha256.Sum256(tc.der), Mode: certcontainer.PrivateKeyRequired, AllowPrivateCA: tc.allow})
			p, e := i.VerifyProbe(tc.data, tc.reported)
			if !errors.Is(e, tc.want) {
				t.Fatalf("got %v want %v", e, tc.want)
			}
			if e != nil && p != nil {
				t.Fatal("failed authority check returned proof")
			}
		})
	}
	i := mustIntent(t, binding(), Selection{SHA256: sha256.Sum256(leaf), Mode: certcontainer.PrivateKeyRequired})
	if p, e := i.VerifyProbe(knownLeaf, 3); !errors.Is(e, ErrInvalid) || p != nil {
		t.Fatal("invalid reported flag accepted")
	}
}

func TestArtifactProofScopeAndOwnership(t *testing.T) {
	pin := sha256.Sum256(fixture(t, "rsa.der"))
	s := Selection{SHA256: pin, Mode: certcontainer.PrivateKeyRequired, AllowPrivateCA: true}
	i := mustIntent(t, binding(), s)
	// Fixed public test password only, to consume the independently produced fixture.
	i.password = "gonetik-synthetic-only"
	probe, e := i.VerifyProbe(fixture(t, "rsa-public-modern.p12"), AuthorityUnknown)
	if e != nil {
		t.Fatal(e)
	}
	data := fixture(t, "rsa-modern.p12")
	a, e := i.VerifyArtifact(data, probe)
	if e != nil || !a.Report().HasPrivateKey {
		t.Fatalf("private artifact rejected: %v", e)
	}
	if a.Metadata() != i.Metadata() {
		t.Fatal("artifact lost its operation binding")
	}
	reader, e := a.Reader()
	if e != nil {
		t.Fatal(e)
	}
	original := append([]byte(nil), data...)
	data[0] ^= 1
	got, e := io.ReadAll(reader)
	if e != nil || !bytes.Equal(got, original) {
		t.Fatal("caller mutation changed verified bytes")
	}
	// A writer may alter its Write argument. The public reader must not expose
	// bytes.Reader.WriteTo, which would hand it the internal verified buffer.
	reader, _ = a.Reader()
	if _, e := io.Copy(mutatingWriter{}, reader); e != nil {
		t.Fatal(e)
	}
	reader, _ = a.Reader()
	got, _ = io.ReadAll(reader)
	if !bytes.Equal(got, original) {
		t.Fatal("writer mutation changed verified bytes")
	}
	r := a.Report()
	if len(r.Others) != 1 {
		t.Fatal("missing additional identity")
	}
	r.Others[0].IsCA = false
	if !a.Report().Others[0].IsCA {
		t.Fatal("artifact report aliases internal state")
	}
	r = probe.Report()
	r.Others[0].IsCA = false
	if !probe.Report().Others[0].IsCA {
		t.Fatal("proof report aliases internal state")
	}
	for _, bad := range []*PublicProof{nil, {}, mustProof(t, mustIntent(t, binding(), s)), mustProof(t, mustIntent(t, Binding{DeviceID: 8, InstanceID: strings.Repeat("b", 32)}, s))} {
		if a, e := i.VerifyArtifact(original, bad); !errors.Is(e, ErrProof) || a != nil {
			t.Fatal("missing/cross-operation proof accepted")
		}
	}
	if a, e := i.VerifyArtifact(fixture(t, "rsa-public-modern.p12"), probe); !errors.Is(e, certcontainer.ErrMissingKey) || a != nil {
		t.Fatal("missing key artifact accepted")
	}
	public := mustIntent(t, binding(), Selection{SHA256: pin, Mode: certcontainer.PublicOnly})
	if a, e := public.VerifyArtifact(fixture(t, "rsa-public-modern.p12"), nil); e != nil || a.Report().HasPrivateKey {
		t.Fatal("public artifact rejected")
	}
	if _, e := public.VerifyArtifact(original, probe); !errors.Is(e, ErrProof) {
		t.Fatal("private proof accepted in public mode")
	}
	var zero Artifact
	if _, e := zero.Reader(); !errors.Is(e, ErrInvalid) {
		t.Fatal("unverified zero artifact readable")
	}
}

type mutatingWriter struct{}

func (mutatingWriter) Write(p []byte) (int, error) {
	for j := range p {
		p[j] ^= 1
	}
	return len(p), nil
}
func mustProof(t *testing.T, i *Intent) *PublicProof {
	t.Helper()
	p, e := i.VerifyProbe(fixture(t, "rsa-public-modern.p12"), AuthorityUnknown)
	if e != nil {
		t.Fatal(e)
	}
	return p
}

func TestFormattingSerializationAndAADIsolation(t *testing.T) {
	i := mustIntent(t, binding(), Selection{SHA256: sha256.Sum256(fixture(t, "rsa.der")), Mode: certcontainer.PrivateKeyRequired, AllowPrivateCA: true})
	i.password = "gonetik-synthetic-only"
	p := mustProof(t, i)
	a, e := i.VerifyArtifact(fixture(t, "rsa-modern.p12"), p)
	if e != nil {
		t.Fatal(e)
	}
	for _, v := range []any{i, *i, p, *p, a, *a} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%p"} {
			out := fmt.Sprintf(format, v)
			if strings.Contains(out, i.password) || strings.Contains(out, "gonetik-cert-") || strings.Contains(out, "rsa") {
				t.Fatalf("secret-bearing formatting: %s", format)
			}
		}
		if raw, e := json.Marshal(v); !errors.Is(e, ErrSerialization) || len(raw) != 0 {
			t.Fatal("secret object serialized")
		}
	}
	box, e := secret.New(bytes.Repeat([]byte{7}, 32))
	if e != nil {
		t.Fatal(e)
	}
	aad, _ := i.PasswordAAD()
	sealed, e := box.Seal([]byte(i.password), aad)
	if e != nil {
		t.Fatal(e)
	}
	opened, e := box.Open(sealed, aad)
	if e != nil || string(opened) != i.password {
		t.Fatal("correct capture binding did not reopen")
	}
	for _, wrong := range [][]byte{secret.CertificateCapturePasswordAAD(8, binding().InstanceID, i.Metadata().OperationID), secret.CertificateCapturePasswordAAD(7, strings.Repeat("b", 32), i.Metadata().OperationID), secret.CertificateCapturePasswordAAD(7, binding().InstanceID, strings.Repeat("c", 32)), secret.BinaryBackupPasswordAAD(7)} {
		if _, e := box.Open(sealed, wrong); e == nil {
			t.Fatal("cross-binding sealed secret opened")
		}
	}
	metadata, e := json.Marshal(i.Metadata())
	if e != nil || bytes.Contains(metadata, []byte(i.password)) {
		t.Fatal("metadata exposed password")
	}
}

func TestVerificationRejectsUnselectedAndOversizedInput(t *testing.T) {
	pin := sha256.Sum256(fixture(t, "rsa.der"))
	i := mustIntent(t, binding(), Selection{SHA256: pin, Mode: certcontainer.PrivateKeyRequired, AllowPrivateCA: true})
	wrong := pin
	wrong[0] ^= 1
	unselected := mustIntent(t, binding(), Selection{SHA256: wrong, Mode: certcontainer.PrivateKeyRequired, AllowPrivateCA: true})
	if p, e := unselected.VerifyProbe(fixture(t, "rsa-public-modern.p12"), AuthorityUnknown); !errors.Is(e, certcontainer.ErrIdentity) || p != nil {
		t.Fatal("unselected public certificate produced a proof")
	}
	oversized := make([]byte, certcontainer.MaxBytes+1)
	if p, e := i.VerifyProbe(oversized, AuthorityUnknown); !errors.Is(e, certcontainer.ErrLimit) || p != nil {
		t.Fatal("oversized probe accepted")
	}
	public := mustIntent(t, binding(), Selection{SHA256: pin, Mode: certcontainer.PublicOnly})
	if a, e := public.VerifyArtifact(oversized, nil); !errors.Is(e, certcontainer.ErrLimit) || a != nil {
		t.Fatal("oversized artifact accepted")
	}
	for _, zero := range []*Intent{nil, {}} {
		if _, e := zero.Password(); !errors.Is(e, ErrInvalid) {
			t.Fatal("uninitialized intent accepted")
		}
		if _, e := zero.VerifyArtifact(nil, nil); !errors.Is(e, ErrInvalid) {
			t.Fatal("uninitialized intent produced artifact")
		}
	}
}

func TestFileReceiptRequiresExactOwnedObject(t *testing.T) {
	i := mustIntent(t, binding(), Selection{SHA256: sha256.Sum256(fixture(t, "rsa.der")), Mode: certcontainer.PrivateKeyRequired})
	m := i.Metadata()
	r := FileReceipt{OperationID: m.OperationID, Role: ArtifactFile, Name: m.ArtifactName, RouterID: "**opaque$id", Size: 12, SHA256: sha256.Sum256([]byte("owned fixture"))}
	if i.ValidateReceipt(r) != nil || !i.Owns(r, r) {
		t.Fatal("valid exact receipt rejected")
	}
	changes := []func(*FileReceipt){func(r *FileReceipt) { r.OperationID = strings.Repeat("b", 32) }, func(r *FileReceipt) { r.RouterID = "*changed" }, func(r *FileReceipt) { r.Name = "other.p12" }, func(r *FileReceipt) { r.Size++ }, func(r *FileReceipt) { r.SHA256[0] ^= 1 }, func(r *FileReceipt) { r.Role = Probe }, func(r *FileReceipt) { r.RouterID = "bad\ncommand" }, func(r *FileReceipt) { r.Size = certcontainer.MaxBytes + 1 }}
	for _, change := range changes {
		changed := r
		change(&changed)
		if i.Owns(r, changed) {
			t.Fatal("replacement or invalid receipt authorized deletion")
		}
	}
	if i.Owns(FileReceipt{}, FileReceipt{}) {
		t.Fatal("empty receipt authorizes cleanup")
	}
	public := mustIntent(t, binding(), Selection{SHA256: m.Selection.SHA256, Mode: certcontainer.PublicOnly})
	probe := r
	probe.OperationID = public.Metadata().OperationID
	probe.Role = Probe
	probe.Name = ""
	if public.ValidateReceipt(probe) == nil {
		t.Fatal("public-only operation owns a probe path")
	}
}
