// Package certcapture defines the shared contract for planned certificate
// transport and persistence. It performs no I/O or capture itself.
package certcapture

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/BlackVS/gonetik/internal/certcontainer"
	"github.com/BlackVS/gonetik/internal/secret"
)

var (
	ErrInvalid       = errors.New("certificate capture binding or selection is invalid")
	ErrPrivateCA     = errors.New("certificate authority or unknown authority requires private-CA approval")
	ErrProof         = errors.New("certificate capture requires its own verified public proof")
	ErrReceipt       = errors.New("certificate capture file ownership is unverified")
	ErrSerialization = errors.New("certificate capture secret value cannot be serialized")
)

type Binding struct {
	DeviceID   int64
	InstanceID string
}
type Selection struct {
	SHA256         [32]byte
	Mode           certcontainer.Mode
	AllowPrivateCA bool
}
type Role string

const (
	Probe        Role = "probe"
	ArtifactFile Role = "artifact"
)

type Cleanup string

const (
	CleanupPending Cleanup = "pending"
	CleanupRemoved Cleanup = "removed"
	CleanupAbsent  Cleanup = "absent"
	CleanupChanged Cleanup = "ownership_changed"
)

type ReportedAuthority uint8

const (
	AuthorityUnknown ReportedAuthority = iota
	AuthorityNo
	AuthorityYes
)

// Source is a fresh metadata snapshot, not an identity selector or trust verdict.
type Source struct {
	OSVersion, CertificateID, Name string
	PinnedHostKey                  string
	Authority                      ReportedAuthority
	PrivateKey, SmartCardKey       *bool
	Trusted                        *bool
	TrustStore                     []string
}

type Metadata struct {
	Binding                                      Binding
	Selection                                    Selection
	OperationID, BlobID, ProbeName, ArtifactName string
}

// Keep secret state behind an unexported pointer: fmt's invalid-verb fallback
// bypasses Formatter, but prints a nested pointer without traversing its fields.
type Intent struct{ *intentState }
type intentState struct {
	metadata Metadata
	password string
}
type PublicProof struct{ *proofState }
type proofState struct {
	metadata Metadata
	report   certcontainer.Report
}
type Artifact struct{ *artifactState }
type artifactState struct {
	metadata Metadata
	data     []byte
	report   certcontainer.Report
}

func canonicalID(s string) bool {
	if len(s) != 32 || strings.ToLower(s) != s {
		return false
	}
	_, e := hex.DecodeString(s)
	return e == nil
}
func validBinding(b Binding) bool { return b.DeviceID > 0 && canonicalID(b.InstanceID) }
func validSelection(s Selection) bool {
	return s.SHA256 != ([32]byte{}) && (s.Mode == certcontainer.PublicOnly || s.Mode == certcontainer.PrivateKeyRequired) && (!s.AllowPrivateCA || s.Mode == certcontainer.PrivateKeyRequired)
}

// NewIntent never accepts a caller-supplied operation, password or remote path.
func NewIntent(binding Binding, selection Selection) (*Intent, error) {
	if !validBinding(binding) || !validSelection(selection) {
		return nil, ErrInvalid
	}
	var nonce [16]byte
	if _, e := rand.Read(nonce[:]); e != nil {
		return nil, ErrInvalid
	}
	id := hex.EncodeToString(nonce[:])
	i := &Intent{&intentState{metadata: Metadata{Binding: binding, Selection: selection, OperationID: id, BlobID: id, ArtifactName: "gonetik-cert-" + id + "-artifact.p12"}}}
	if selection.Mode == certcontainer.PrivateKeyRequired {
		var password [32]byte
		if _, e := rand.Read(password[:]); e != nil {
			return nil, ErrInvalid
		}
		i.password = hex.EncodeToString(password[:])
		i.metadata.ProbeName = "gonetik-cert-" + id + "-probe.p12"
	}
	return i, nil
}
func (i *Intent) valid() bool {
	return i != nil && i.intentState != nil && validBinding(i.metadata.Binding) && validSelection(i.metadata.Selection) && canonicalID(i.metadata.OperationID)
}
func (i *Intent) Metadata() Metadata {
	if i == nil || i.intentState == nil {
		return Metadata{}
	}
	return i.metadata
}
func (i *Intent) Password() (string, error) {
	if !i.valid() {
		return "", ErrInvalid
	}
	return i.password, nil
}
func (i *Intent) PasswordAAD() ([]byte, error) {
	if !i.valid() || i.metadata.Selection.Mode != certcontainer.PrivateKeyRequired {
		return nil, ErrInvalid
	}
	m := i.metadata
	return secret.CertificateCapturePasswordAAD(m.Binding.DeviceID, m.Binding.InstanceID, m.OperationID), nil
}

func (i *Intent) VerifyProbe(data []byte, reported ReportedAuthority) (*PublicProof, error) {
	if !i.valid() || i.metadata.Selection.Mode != certcontainer.PrivateKeyRequired || reported > AuthorityYes {
		return nil, ErrInvalid
	}
	if len(data) > certcontainer.MaxBytes {
		return nil, certcontainer.ErrLimit
	}
	r, e := certcontainer.Verify(append([]byte(nil), data...), "", i.metadata.Selection.SHA256, certcontainer.PublicOnly)
	if e != nil {
		return nil, e
	}
	s := r.Selected
	if (reported == AuthorityYes || s.IsCA || s.KeyCertSign || !s.BasicConstraintsKnown) && !i.metadata.Selection.AllowPrivateCA {
		return nil, ErrPrivateCA
	}
	return &PublicProof{&proofState{metadata: i.metadata, report: r}}, nil
}

// VerifyArtifact copies the bounded input before verification, so later caller
// mutation cannot change the bytes handed to the future encrypted publisher.
func (i *Intent) VerifyArtifact(data []byte, proof *PublicProof) (*Artifact, error) {
	if !i.valid() {
		return nil, ErrInvalid
	}
	if i.metadata.Selection.Mode == certcontainer.PrivateKeyRequired && (proof == nil || proof.proofState == nil || proof.metadata != i.metadata) {
		return nil, ErrProof
	}
	if i.metadata.Selection.Mode == certcontainer.PublicOnly && proof != nil {
		return nil, ErrProof
	}
	if len(data) > certcontainer.MaxBytes {
		return nil, certcontainer.ErrLimit
	}
	owned := append([]byte(nil), data...)
	r, e := certcontainer.Verify(owned, i.password, i.metadata.Selection.SHA256, i.metadata.Selection.Mode)
	if e != nil {
		return nil, e
	}
	return &Artifact{&artifactState{metadata: i.metadata, data: owned, report: r}}, nil
}
func (a *Artifact) Metadata() Metadata {
	if a == nil || a.artifactState == nil {
		return Metadata{}
	}
	return a.metadata
}
func cloneReport(r certcontainer.Report) certcontainer.Report {
	r.Others = append([]certcontainer.Identity(nil), r.Others...)
	return r
}
func (p *PublicProof) Report() certcontainer.Report {
	if p == nil || p.proofState == nil {
		return certcontainer.Report{}
	}
	return cloneReport(p.report)
}
func (a *Artifact) Report() certcontainer.Report {
	if a == nil || a.artifactState == nil {
		return certcontainer.Report{}
	}
	return cloneReport(a.report)
}
func (a *Artifact) Reader() (io.Reader, error) {
	if a == nil || a.artifactState == nil || len(a.data) == 0 || a.report.SizeBytes != len(a.data) || a.report.Selected.SHA256 == ([32]byte{}) {
		return nil, ErrInvalid
	}
	return &artifactReader{reader: bytes.NewReader(a.data)}, nil
}

// Expose Read alone: bytes.Reader.WriteTo passes its backing slice to a writer,
// which could otherwise change the already verified artifact.
type artifactReader struct{ reader *bytes.Reader }

func (r *artifactReader) Read(p []byte) (int, error) { return r.reader.Read(p) }

// Formatter redacts ordinary diagnostics. The private state pointer also keeps
// fmt's invalid-verb fallback from recursively exposing secret-bearing fields.
func (i Intent) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, "<certificate capture intent>") }
func (p PublicProof) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "<certificate public proof>")
}
func (a Artifact) Format(s fmt.State, _ rune)      { _, _ = io.WriteString(s, "<certificate artifact>") }
func (i Intent) MarshalJSON() ([]byte, error)      { return nil, ErrSerialization }
func (p PublicProof) MarshalJSON() ([]byte, error) { return nil, ErrSerialization }
func (a Artifact) MarshalJSON() ([]byte, error)    { return nil, ErrSerialization }

type FileReceipt struct {
	OperationID    string
	Role           Role
	Name, RouterID string
	Size           int64
	SHA256         [32]byte
}

func (i *Intent) ValidateReceipt(r FileReceipt) error {
	if !i.valid() || r.OperationID != i.metadata.OperationID || r.RouterID == "" || len(r.RouterID) > 4096 || !utf8.ValidString(r.RouterID) || r.Size < 1 || r.Size > certcontainer.MaxBytes || r.SHA256 == ([32]byte{}) {
		return ErrReceipt
	}
	for _, c := range r.RouterID {
		if unicode.IsControl(c) {
			return ErrReceipt
		}
	}
	name := ""
	switch r.Role {
	case Probe:
		name = i.metadata.ProbeName
	case ArtifactFile:
		name = i.metadata.ArtifactName
	default:
		return ErrReceipt
	}
	if name == "" || r.Name != name {
		return ErrReceipt
	}
	return nil
}

// Owns authorizes only the equality comparison. The transport must still hold
// its device lease, obtain a fresh receipt and remove only the quoted exact ID.
func (i *Intent) Owns(recorded, current FileReceipt) bool {
	return i.ValidateReceipt(recorded) == nil && i.ValidateReceipt(current) == nil && recorded == current
}

// Journal implementations must verify the actual device lease/instance and
// commit preparation before returning success. This interface grants no lease.
// Prepare seals the password with Intent.PasswordAAD and reserves both roles and
// the blob ID. Observe is immutable/idempotent for the same receipt. Cleanup
// status remains independent of artifact verification/publication.
// Prepare must also bind Source.PinnedHostKey to the device's already-recorded
// key; Observe checkpoints ownership and never establishes verified publication.
type Journal interface {
	CheckLease(context.Context, Binding) error
	Prepare(context.Context, *Intent, Source) error
	Observe(context.Context, FileReceipt) error
	RecordCleanup(context.Context, string, Role, Cleanup) error
}
