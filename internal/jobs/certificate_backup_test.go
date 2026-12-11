package jobs

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/certcapture"
	"github.com/BlackVS/gonetik/internal/certcontainer"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/driver"
	"github.com/BlackVS/gonetik/internal/driver/routeros"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"golang.org/x/crypto/ssh"
)

type certificateDialer struct {
	capture func(context.Context, domain.Device, routeros.CertificateCaptureRequest, certcapture.Journal) (routeros.CertificateCaptureResult, error)
}

func (d *certificateDialer) Dial(context.Context, domain.Device) (driver.Session, error) {
	panic("certificate collection must not use ordinary Dial/TOFU")
}
func (d *certificateDialer) CaptureCertificate(ctx context.Context, dev domain.Device, r routeros.CertificateCaptureRequest, j certcapture.Journal) (routeros.CertificateCaptureResult, error) {
	return d.capture(ctx, dev, r, j)
}

type certificateEngineFixture struct {
	e    *Engine
	d    *certificateDialer
	dev  domain.Device
	plan []sqlite.CertificateAttemptSelection
	dir  string
	data []byte
}

func newCertificateEngineFixture(t *testing.T) *certificateEngineFixture {
	t.Helper()
	f := &certificateEngineFixture{d: &certificateDialer{}, dir: filepath.Join(t.TempDir(), "blobs")}
	f.e, _ = testEngine(t, f.d, nil)
	var err error
	f.e.Box, err = secret.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	f.e.Blob, err = blob.NewOwned(f.dir, f.e.Box, f.e.Store.BlobWork)
	if err != nil {
		t.Fatal(err)
	}
	id, err := f.e.Store.CreateDevice(context.Background(), domain.Device{Name: "synthetic", Address: "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	f.dev, err = f.e.Store.GetDevice(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pin := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	if err = f.e.Store.PinHostKey(context.Background(), id, signer.PublicKey().Type(), pin, "synthetic"); err != nil {
		t.Fatal(err)
	}
	der, err := os.ReadFile("../certcontainer/testdata/rsa.der")
	if err != nil {
		t.Fatal(err)
	}
	f.data, err = os.ReadFile("../certcontainer/testdata/rsa-public-modern.p12")
	if err != nil {
		t.Fatal(err)
	}
	f.plan = []sqlite.CertificateAttemptSelection{{Selection: certcapture.Selection{SHA256: sha256.Sum256(der), Mode: certcontainer.PublicOnly}, Requirements: sqlite.CertificateRequirements{ServicesKnown: true, Services: []string{"synthetic-service"}}}}
	f.d.capture = f.capture
	return f
}

func (f *certificateEngineFixture) capture(ctx context.Context, _ domain.Device, r routeros.CertificateCaptureRequest, j certcapture.Journal) (out routeros.CertificateCaptureResult, err error) {
	i, err := certcapture.NewIntent(r.Binding, r.Selection)
	if err != nil {
		return out, err
	}
	out.Intent = i
	out.Source = certcapture.Source{OSVersion: "7.synthetic", CertificateID: "*1", Name: "synthetic", PinnedHostKey: r.PinnedHostKey, Authority: certcapture.AuthorityNo}
	if err = j.Prepare(ctx, i, out.Source); err != nil {
		return out, err
	}
	m := i.Metadata()
	if err = j.Observe(ctx, certcapture.FileReceipt{OperationID: m.OperationID, Role: certcapture.ArtifactFile, Name: m.ArtifactName, RouterID: "*2", Size: int64(len(f.data)), SHA256: sha256.Sum256(f.data)}); err != nil {
		return out, err
	}
	out.Artifact, err = i.VerifyArtifact(f.data, nil)
	return out, err
}

func (f *certificateEngineFixture) verify(t *testing.T, id string) {
	t.Helper()
	r, err := blob.OpenReadOnly(f.dir, f.e.Box)
	if err != nil {
		t.Fatal(err)
	}
	b, err := f.e.Store.VerifyCertificateBackup(context.Background(), id, r, f.e.Box)
	if err != nil || len(b.Capture.Requirements.Services) != 1 {
		t.Fatalf("readback/requirements: %v", err)
	}
}

func TestCertificateEngineCompleteAndRetainedPartial(t *testing.T) {
	f := newCertificateEngineFixture(t)
	ctx := context.Background()
	a, err := f.e.BackupCertificates(ctx, f.dev.ID, f.plan)
	if err != nil || a.State != "captured" || !a.Items[0].Published {
		t.Fatalf("complete: %v %+v", err, a)
	}
	f.verify(t, a.Items[0].OperationID)
	missing := f.plan[0]
	missing.Selection.SHA256[0] ^= 255
	missing.Requirements = sqlite.CertificateRequirements{}
	f.d.capture = func(ctx context.Context, dev domain.Device, r routeros.CertificateCaptureRequest, j certcapture.Journal) (routeros.CertificateCaptureResult, error) {
		if r.Selection == missing.Selection {
			return routeros.CertificateCaptureResult{}, errors.New("sensitive device diagnostic")
		}
		return f.capture(ctx, dev, r, j)
	}
	partial, err := f.e.BackupCertificates(ctx, f.dev.ID, []sqlite.CertificateAttemptSelection{missing, f.plan[0]})
	if !errors.Is(err, ErrCertificateBackup) || partial.State != "incomplete" || partial.Items[0].OperationID != "" || !partial.Items[1].Published {
		t.Fatalf("partial: %v %+v", err, partial)
	}
	f.verify(t, partial.Items[1].OperationID)
	f.verify(t, a.Items[0].OperationID)
	// A prepared but mismatched first selection must use its own unknown
	// requirements, then allow the second item's different requirements.
	f.d.capture = f.capture
	partial, err = f.e.BackupCertificates(ctx, f.dev.ID, []sqlite.CertificateAttemptSelection{missing, f.plan[0]})
	if err != ErrCertificateBackup || partial.State != "incomplete" || partial.Items[0].OperationID == "" || !partial.Items[1].Published {
		t.Fatalf("prepared partial: %v %+v", err, partial)
	}
	f.verify(t, partial.Items[1].OperationID)
	capture, err := f.e.Store.GetCertificateCapture(ctx, partial.Items[0].OperationID)
	if err != nil || capture.State != "failed" || capture.Requirements.ServicesKnown {
		t.Fatal("failed selection or per-item requirements lost")
	}
	if err := f.e.Store.ReconcileCertificateArtifactOffline(ctx, partial.Items[0].OperationID, f.e.Blob); err != nil {
		t.Fatal(err)
	}
	f.verify(t, a.Items[0].OperationID)
	ok, err := f.e.Store.AcquireDeviceLock(ctx, f.dev.ID, "competitor", time.Minute)
	if err != nil || !ok {
		t.Fatal("lease not released")
	}
	_ = f.e.Store.ReleaseDeviceLock(ctx, f.dev.ID, "competitor")
}

func TestCertificateEngineRefusesUnsuccessfulArtifacts(t *testing.T) {
	for _, scenario := range []string{"capture-error", "nil-artifact", "unlinked", "wrong-operation", "private-downgrade", "cancel", "lost-lease", "deleted-device", "pin-changed", "blob-failure"} {
		t.Run(scenario, func(t *testing.T) {
			f := newCertificateEngineFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if scenario == "private-downgrade" {
				f.plan[0].Selection.Mode = certcontainer.PrivateKeyRequired
			}
			f.d.capture = func(ctx context.Context, dev domain.Device, r routeros.CertificateCaptureRequest, j certcapture.Journal) (routeros.CertificateCaptureResult, error) {
				if ok, err := f.e.Store.AcquireDeviceLock(ctx, dev.ID, "competitor", time.Minute); err != nil || ok {
					t.Fatal("ordinary lease not held")
				}
				if scenario == "unlinked" {
					i, _ := certcapture.NewIntent(r.Binding, r.Selection)
					a, _ := i.VerifyArtifact(f.data, nil)
					return routeros.CertificateCaptureResult{Intent: i, Artifact: a}, nil
				}
				out, err := f.capture(ctx, dev, r, j)
				if scenario == "private-downgrade" {
					return out, err
				}
				if err != nil {
					t.Fatal(err)
				}
				switch scenario {
				case "capture-error":
					return out, errors.New("secret diagnostic")
				case "nil-artifact":
					out.Artifact = nil
				case "wrong-operation":
					i, _ := certcapture.NewIntent(r.Binding, r.Selection)
					out.Artifact, _ = i.VerifyArtifact(f.data, nil)
				case "cancel":
					cancel()
				case "lost-lease":
					if err := f.e.Store.ReleaseDeviceLock(ctx, dev.ID, f.e.ownerID); err != nil {
						t.Fatal(err)
					}
				case "deleted-device":
					if err := f.e.Store.DeleteDevice(ctx, dev.ID); err != nil {
						t.Fatal(err)
					}
				case "pin-changed":
					if err := f.e.Store.PinHostKey(ctx, dev.ID, "ssh-ed25519", "changed", "changed"); err != nil {
						t.Fatal(err)
					}
				case "blob-failure":
					if err := os.Remove(f.dir); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(f.dir, []byte("not a directory"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				return out, nil
			}
			a, err := f.e.BackupCertificates(ctx, f.dev.ID, f.plan)
			if err != ErrCertificateBackup || a.ID == "" || a.State == "captured" || a.Items[0].Published {
				t.Fatalf("refusal: %v %+v", err, a)
			}
			if a.State == "running" {
				if err := f.e.Store.InterruptCertificateAttemptOffline(context.Background(), a.ID); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestCertificateEngineValidatesBeforeNetwork(t *testing.T) {
	f := newCertificateEngineFixture(t)
	f.d.capture = func(context.Context, domain.Device, routeros.CertificateCaptureRequest, certcapture.Journal) (routeros.CertificateCaptureResult, error) {
		t.Fatal("unexpected network")
		return routeros.CertificateCaptureResult{}, nil
	}
	for _, plan := range [][]sqlite.CertificateAttemptSelection{nil, {f.plan[0], f.plan[0]}} {
		if a, err := f.e.BackupCertificates(context.Background(), f.dev.ID, plan); err != ErrCertificateBackup || a.ID != "" {
			t.Fatal("invalid manifest accepted")
		}
	}
}
