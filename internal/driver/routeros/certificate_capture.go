package routeros

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/BlackVS/gonetik/internal/certcapture"
	"github.com/BlackVS/gonetik/internal/certcontainer"
	"github.com/BlackVS/gonetik/internal/certwire"
	"github.com/BlackVS/gonetik/internal/driver"
	"github.com/BlackVS/gonetik/deps/gotik-core/roscmd"
	"golang.org/x/crypto/ssh"
)

var (
	ErrCertificateCaptureLease       = errors.New("certificate capture lease is unavailable")
	ErrCertificateCaptureJournal     = errors.New("certificate capture journal failed")
	ErrCertificateCaptureSource      = errors.New("certificate capture source is incomplete or changed")
	ErrCertificateCaptureNamespace   = errors.New("certificate capture namespace is already occupied")
	ErrCertificateCaptureExport      = errors.New("certificate export completion is unconfirmed")
	ErrCertificateCaptureRead        = errors.New("certificate capture file is unavailable or changed")
	ErrCertificateCaptureVerify      = errors.New("certificate capture content verification failed")
	ErrCertificateCaptureInterrupted = errors.New("certificate capture was interrupted")
	ErrCertificateCaptureConnect     = errors.New("certificate capture connection failed")
)

type CertificateCaptureRequest struct {
	Binding   certcapture.Binding
	Selection certcapture.Selection
	// PinnedHostKey is the single existing known_hosts public key. A generic
	// target callback may enroll hosts and is deliberately not used here.
	PinnedHostKey string
}
type CertificateCaptureResult struct {
	Intent   *certcapture.Intent
	Artifact *certcapture.Artifact
	Source   certcapture.Source
	Cleanup  map[certcapture.Role]certcapture.Cleanup
}

// CaptureCertificate is an internal driver operation, with no advertised
// capability or job/API/GUI/CLI caller. Journal implementations must enforce the
// caller-held lease and durable preparation; the interface is not a sandbox.
func CaptureCertificate(ctx context.Context, target driver.Target, request CertificateCaptureRequest, journal certcapture.Journal) (result CertificateCaptureResult, err error) {
	if journal == nil {
		return result, ErrCertificateCaptureJournal
	}
	i, e := certcapture.NewIntent(request.Binding, request.Selection)
	if e != nil {
		return result, e
	}
	if len(request.PinnedHostKey) > 16<<10 {
		return result, ErrCertificateCaptureSource
	}
	key, _, options, rest, e := ssh.ParseAuthorizedKey([]byte(request.PinnedHostKey))
	if e != nil || len(options) != 0 || len(strings.TrimSpace(string(rest))) != 0 {
		return result, ErrCertificateCaptureSource
	}
	target.HostKeyCallback = ssh.FixedHostKey(key)
	target.KeyPEM = append([]byte(nil), target.KeyPEM...)
	s := &certificateCapture{target: target, intent: i, journal: journal, pin: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))), baseline: map[string]bool{}, objects: map[certcapture.Role]captureFile{}, receipts: map[certcapture.Role]certcapture.FileReceipt{}, attempted: map[certcapture.Role]bool{}, acknowledged: map[certcapture.Role]bool{}}
	result.Intent = i
	if e = s.lease(ctx); e != nil {
		return result, e
	}
	w, e := certwire.Dial(ctx, target)
	if e != nil {
		return result, ErrCertificateCaptureConnect
	}
	defer w.Close()
	s.source, e = s.readSource(ctx, w)
	if e != nil {
		return result, e
	}
	result.Source = copyCaptureSource(s.source)
	files, e := s.files(ctx, w)
	if e != nil {
		return result, e
	}
	for _, f := range files {
		s.baseline[f.ID] = true
		for _, role := range s.roles() {
			if f.Name == s.name(role) {
				return result, ErrCertificateCaptureNamespace
			}
		}
	}
	if e = s.lease(ctx); e != nil {
		return result, e
	}
	if journal.Prepare(ctx, i, copyCaptureSource(s.source)) != nil {
		return result, ErrCertificateCaptureJournal
	}
	defer func() {
		w.Close()
		var lost bool
		result.Cleanup, lost = s.cleanup(context.WithoutCancel(ctx))
		if lost {
			result.Artifact = nil
			if err == nil {
				err = ErrCertificateCaptureLease
			}
		}
		if err == nil && captureExpired(ctx) {
			result.Artifact = nil
			err = ErrCertificateCaptureInterrupted
		}
	}()
	var proof *certcapture.PublicProof
	if request.Selection.Mode == certcontainer.PrivateKeyRequired {
		data, e := s.export(ctx, w, certcapture.Probe, "")
		if e != nil {
			return result, e
		}
		proof, e = i.VerifyProbe(data, s.source.Authority)
		if e != nil {
			if errors.Is(e, certcapture.ErrPrivateCA) {
				return result, certcapture.ErrPrivateCA
			}
			return result, ErrCertificateCaptureVerify
		}
		if e = s.sameSource(ctx, w); e != nil {
			return result, e
		}
	}
	password, e := i.Password()
	if e != nil {
		return result, ErrCertificateCaptureVerify
	}
	data, e := s.export(ctx, w, certcapture.ArtifactFile, password)
	if e != nil {
		return result, e
	}
	artifact, e := i.VerifyArtifact(data, proof)
	if e != nil {
		return result, ErrCertificateCaptureVerify
	}
	if e = s.sameSource(ctx, w); e != nil {
		return result, e
	}
	result.Artifact = artifact
	return result, nil
}

type certificateCapture struct {
	target                  driver.Target
	intent                  *certcapture.Intent
	journal                 certcapture.Journal
	pin                     string
	source                  certcapture.Source
	baseline                map[string]bool
	objects                 map[certcapture.Role]captureFile
	receipts                map[certcapture.Role]certcapture.FileReceipt
	attempted, acknowledged map[certcapture.Role]bool
}

func captureExpired(ctx context.Context) bool {
	d, ok := ctx.Deadline()
	return ctx.Err() != nil || (ok && !time.Now().Before(d))
}
func (s *certificateCapture) lease(ctx context.Context) error {
	if captureExpired(ctx) {
		return ErrCertificateCaptureInterrupted
	}
	if e := s.journal.CheckLease(ctx, s.intent.Metadata().Binding); e != nil {
		if captureExpired(ctx) {
			return ErrCertificateCaptureInterrupted
		}
		return ErrCertificateCaptureLease
	}
	if captureExpired(ctx) {
		return ErrCertificateCaptureInterrupted
	}
	return nil
}
func (s *certificateCapture) exec(ctx context.Context, w *certwire.Transport, command string, stage error) ([]byte, error) {
	if e := s.lease(ctx); e != nil {
		return nil, e
	}
	b, e := w.Exec(ctx, command)
	if e != nil {
		return nil, stage
	}
	return b, nil
}
func (s *certificateCapture) roles() []certcapture.Role {
	if s.intent.Metadata().Selection.Mode == certcontainer.PrivateKeyRequired {
		return []certcapture.Role{certcapture.Probe, certcapture.ArtifactFile}
	}
	return []certcapture.Role{certcapture.ArtifactFile}
}
func (s *certificateCapture) name(role certcapture.Role) string {
	m := s.intent.Metadata()
	if role == certcapture.Probe {
		return m.ProbeName
	}
	return m.ArtifactName
}
func copyCaptureSource(in certcapture.Source) certcapture.Source {
	if in.TrustStore != nil {
		in.TrustStore = append([]string{}, in.TrustStore...)
	}
	for _, p := range []**bool{&in.Trusted, &in.PrivateKey, &in.SmartCardKey} {
		if *p != nil {
			v := **p
			*p = &v
		}
	}
	return in
}
func (s *certificateCapture) readSource(ctx context.Context, w *certwire.Transport) (certcapture.Source, error) {
	var source certcapture.Source
	b, e := s.exec(ctx, w, captureVersionCommand, ErrCertificateCaptureSource)
	if e != nil {
		return source, e
	}
	v, e := captureFrame(b, captureVersionBegin, captureVersionEnd)
	if e != nil || !captureText(v, 256, false) || !strings.HasPrefix(v, "7.") {
		return source, ErrCertificateCaptureSource
	}
	b, e = s.exec(ctx, w, certificateCommand, ErrCertificateCaptureSource)
	if e != nil {
		return source, e
	}
	items, e := parseCertificates(string(b))
	if e != nil {
		return source, ErrCertificateCaptureSource
	}
	metadata := s.intent.Metadata()
	pin := hex.EncodeToString(metadata.Selection.SHA256[:])
	for _, c := range items {
		if c.Fingerprint == pin {
			if s.intent.Metadata().Selection.Mode == certcontainer.PrivateKeyRequired && ((c.PrivateKey != nil && !*c.PrivateKey) || (c.SmartCardKey != nil && *c.SmartCardKey)) {
				return source, ErrCertificateCaptureVerify
			}
			authority := certcapture.AuthorityUnknown
			if c.Authority != nil {
				authority = certcapture.AuthorityNo
				if *c.Authority {
					authority = certcapture.AuthorityYes
				}
			}
			return copyCaptureSource(certcapture.Source{OSVersion: v, CertificateID: c.ID, Name: c.Name, PinnedHostKey: s.pin, Authority: authority, PrivateKey: c.PrivateKey, SmartCardKey: c.SmartCardKey, Trusted: c.Trusted, TrustStore: c.TrustStore}), nil
		}
	}
	return source, ErrCertificateCaptureSource
}
func (s *certificateCapture) sameSource(ctx context.Context, w *certwire.Transport) error {
	current, e := s.readSource(ctx, w)
	if e != nil {
		return e
	}
	if !reflect.DeepEqual(current, s.source) {
		return ErrCertificateCaptureSource
	}
	return s.lease(ctx)
}
func (s *certificateCapture) files(ctx context.Context, w *certwire.Transport) ([]captureFile, error) {
	b, e := s.exec(ctx, w, captureFilesCommand, ErrCertificateCaptureSource)
	if e != nil {
		return nil, e
	}
	return parseCaptureFiles(b)
}
func findCaptureFile(files []captureFile, name string) (captureFile, bool) {
	for _, f := range files {
		if f.Name == name {
			return f, true
		}
	}
	return captureFile{}, false
}
func (s *certificateCapture) export(ctx context.Context, w *certwire.Transport, role certcapture.Role, password string) ([]byte, error) {
	files, e := s.files(ctx, w)
	if e != nil {
		return nil, e
	}
	if _, found := findCaptureFile(files, s.name(role)); found {
		return nil, ErrCertificateCaptureNamespace
	}
	args := map[string]string{"type": "pkcs12", "file-name": strings.TrimSuffix(s.name(role), ".p12")}
	if password != "" {
		args["export-passphrase"] = password
	}
	command, e := (roscmd.Command{Path: "/certificate", Verb: "export-certificate", Ref: s.source.CertificateID, Args: args}).Render()
	if e != nil {
		return nil, ErrCertificateCaptureExport
	}
	metadata := s.intent.Metadata()
	fingerprint := hex.EncodeToString(metadata.Selection.SHA256[:])
	qID, _ := roscmd.Quote(s.source.CertificateID)
	qPin, _ := roscmd.Quote(fingerprint)
	qUpper, _ := roscmd.Quote(strings.ToUpper(fingerprint))
	command = `:if (([/certificate/get ` + qID + ` fingerprint] = ` + qPin + `) || ([/certificate/get ` + qID + ` fingerprint] = ` + qUpper + `)) do={ ` + command + `; :put "` + captureExportOK + `" }`
	if e = s.lease(ctx); e != nil {
		return nil, e
	}
	s.attempted[role] = true
	b, e := s.exec(ctx, w, command, ErrCertificateCaptureExport)
	if e != nil {
		return nil, e
	}
	if strings.TrimSpace(string(b)) != captureExportOK {
		return nil, ErrCertificateCaptureExport
	}
	s.acknowledged[role] = true
	return s.observe(ctx, w, role)
}

// receipt takes a full bounded observation and preserves the earliest observed
// identity/content. A changed object is never adopted to authorize deletion.
func (s *certificateCapture) receipt(ctx context.Context, w *certwire.Transport, role certcapture.Role) ([]byte, certcapture.FileReceipt, error) {
	var zero certcapture.FileReceipt
	files, e := s.files(ctx, w)
	if e != nil {
		return nil, zero, e
	}
	f, found := findCaptureFile(files, s.name(role))
	if !found || s.baseline[f.ID] {
		return nil, zero, ErrCertificateCaptureRead
	}
	if old, known := s.objects[role]; known && old != f {
		return nil, zero, certcapture.ErrReceipt
	}
	s.objects[role] = f
	if !f.SizeKnown || f.Size < 1 || f.Size > certcontainer.MaxBytes {
		return nil, zero, ErrCertificateCaptureRead
	}
	if e = s.lease(ctx); e != nil {
		return nil, zero, e
	}
	data, e := w.Read(ctx, s.intent, role)
	if e != nil || int64(len(data)) != f.Size {
		return nil, zero, ErrCertificateCaptureRead
	}
	files, e = s.files(ctx, w)
	if e != nil {
		return nil, zero, e
	}
	after, found := findCaptureFile(files, f.Name)
	if !found || after != f {
		return nil, zero, certcapture.ErrReceipt
	}
	r := certcapture.FileReceipt{OperationID: s.intent.Metadata().OperationID, Role: role, Name: f.Name, RouterID: f.ID, Size: f.Size, SHA256: sha256.Sum256(data)}
	if s.intent.ValidateReceipt(r) != nil {
		return nil, zero, certcapture.ErrReceipt
	}
	if old, known := s.receipts[role]; known && !s.intent.Owns(old, r) {
		return nil, zero, certcapture.ErrReceipt
	}
	return data, r, nil
}
func (s *certificateCapture) observe(ctx context.Context, w *certwire.Transport, role certcapture.Role) ([]byte, error) {
	data, r, e := s.receipt(ctx, w, role)
	if e != nil {
		return nil, e
	}
	s.receipts[role] = r
	if e = s.lease(ctx); e != nil {
		return nil, e
	}
	if s.journal.Observe(ctx, r) != nil {
		return nil, ErrCertificateCaptureJournal
	}
	return data, nil
}

func (s *certificateCapture) cleanup(parent context.Context) (map[certcapture.Role]certcapture.Cleanup, bool) {
	states := map[certcapture.Role]certcapture.Cleanup{}
	for _, role := range s.roles() {
		states[role] = certcapture.CleanupPending
	}
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	for _, role := range s.roles() {
		if e := s.lease(ctx); e != nil {
			if errors.Is(e, ErrCertificateCaptureLease) {
				return states, true
			}
			continue
		}
		w, e := certwire.Dial(ctx, s.target)
		if e != nil {
			continue
		}
		state, e := s.cleanupRole(ctx, w, role)
		w.Close()
		if errors.Is(e, ErrCertificateCaptureLease) {
			return states, true
		}
		if e != nil {
			continue
		}
		if e = s.lease(ctx); e != nil {
			if errors.Is(e, ErrCertificateCaptureLease) {
				return states, true
			}
			continue
		}
		if s.journal.RecordCleanup(ctx, s.intent.Metadata().OperationID, role, state) == nil {
			states[role] = state
		}
	}
	return states, false
}
func (s *certificateCapture) cleanupRole(ctx context.Context, w *certwire.Transport, role certcapture.Role) (certcapture.Cleanup, error) {
	pending := certcapture.CleanupPending
	files, e := s.files(ctx, w)
	if e != nil {
		return pending, e
	}
	// A cancelled/unacknowledged export may create a file after this inventory.
	if s.attempted[role] && !s.acknowledged[role] {
		return pending, nil
	}
	f, found := findCaptureFile(files, s.name(role))
	if !found {
		if old, known := s.objects[role]; known {
			for _, current := range files {
				if current.ID == old.ID {
					return certcapture.CleanupChanged, nil
				}
			}
		}
		return certcapture.CleanupAbsent, nil
	}
	if !s.attempted[role] || s.baseline[f.ID] {
		return certcapture.CleanupChanged, nil
	}
	_, known := s.receipts[role]
	_, e = s.observe(ctx, w, role)
	if e != nil {
		if errors.Is(e, certcapture.ErrReceipt) {
			return certcapture.CleanupChanged, nil
		}
		return pending, e
	}
	if !known {
		if _, _, e = s.receipt(ctx, w, role); e != nil {
			if errors.Is(e, certcapture.ErrReceipt) {
				return certcapture.CleanupChanged, nil
			}
			return pending, e
		}
	}
	r := s.receipts[role]
	q, e := roscmd.Quote(r.RouterID)
	if e != nil {
		return pending, ErrCertificateCaptureRead
	}
	qName, _ := roscmd.Quote(r.Name)
	command := `:if (([/file/get ` + q + ` name] = ` + qName + `) && ([/file/get ` + q + ` size] = ` + strconv.FormatInt(r.Size, 10) + `)) do={ /file remove ` + q + `; :put "` + captureRemoveOK + `" }`
	b, e := s.exec(ctx, w, command, ErrCertificateCaptureRead)
	if e != nil || strings.TrimSpace(string(b)) != captureRemoveOK {
		return pending, e
	}
	files, e = s.files(ctx, w)
	if e != nil {
		return pending, e
	}
	for _, current := range files {
		if current.ID == r.RouterID || current.Name == r.Name {
			return certcapture.CleanupChanged, nil
		}
	}
	return certcapture.CleanupRemoved, nil
}
