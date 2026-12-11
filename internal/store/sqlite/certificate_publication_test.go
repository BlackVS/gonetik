package sqlite

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/certcapture"
	"github.com/BlackVS/gonetik/internal/certcontainer"
	"github.com/BlackVS/gonetik/internal/secret"
)

type publicationFixture struct {
	*certificateJournalFixture
	i     *certcapture.Intent
	a     *certcapture.Artifact
	blobs *blob.Store
	dir   string
	data  []byte
}

func newPublicationFixture(t *testing.T, private bool) *publicationFixture {
	return newPublicationFixtureWithPrepare(t, private, nil)
}
func newPublicationFixtureWithPrepare(t *testing.T, private bool, prepare func(*publicationFixture) error) *publicationFixture {
	t.Helper()
	f := &publicationFixture{certificateJournalFixture: newCertificateJournalFixture(t), dir: filepath.Join(t.TempDir(), "blobs")}
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic-publication"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature}
	der, e := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	keyDER, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	mode := certcontainer.PublicOnly
	if private {
		mode = certcontainer.PrivateKeyRequired
	}
	f.i, e = certcapture.NewIntent(f.binding, certcapture.Selection{SHA256: sha256.Sum256(der), Mode: mode})
	if e != nil {
		t.Fatal(e)
	}
	f.source.Authority = certcapture.AuthorityNo
	if prepare == nil {
		prepare = func(f *publicationFixture) error { return f.j.Prepare(context.Background(), f.i, f.source) }
	}
	if e = prepare(f); e != nil {
		t.Fatal(e)
	}
	password, _ := f.i.Password()
	f.data = publicationPFX(der, keyDER, password, private)
	var proof *certcapture.PublicProof
	if private {
		proof, e = f.i.VerifyProbe(publicationPFX(der, nil, "", false), certcapture.AuthorityNo)
		if e != nil {
			t.Fatal(e)
		}
	}
	f.a, e = f.i.VerifyArtifact(f.data, proof)
	if e != nil {
		t.Fatal(e)
	}
	if e = f.j.Observe(context.Background(), receiptFor(f.i, certcapture.ArtifactFile, f.data)); e != nil {
		t.Fatal(e)
	}
	f.blobs, e = blob.New(f.dir, f.box)
	if e != nil {
		t.Fatal(e)
	}
	return f
}
func (f *publicationFixture) verify(t *testing.T) (CertificateBackup, error) {
	t.Helper()
	r, e := blob.OpenReadOnly(f.dir, f.box)
	if e != nil {
		t.Fatal(e)
	}
	return f.st.VerifyCertificateBackup(context.Background(), f.i.Metadata().OperationID, r, f.box)
}
func (f *publicationFixture) release(t *testing.T) {
	t.Helper()
	if e := f.st.ReleaseDeviceLock(context.Background(), f.binding.DeviceID, "capture-owner"); e != nil {
		t.Fatal(e)
	}
}

func TestCertificatePublicationPublicPrivateReopen(t *testing.T) {
	for _, private := range []bool{false, true} {
		t.Run(map[bool]string{false: "public", true: "private"}[private], func(t *testing.T) {
			f := newPublicationFixture(t, private)
			ctx := context.Background()
			if _, e := f.verify(t); e == nil {
				t.Fatal("prepared capture is usable")
			}
			out, e := f.j.PublishCertificate(ctx, f.a, f.blobs)
			if e != nil {
				t.Fatal(e)
			}
			if out.Capture.State != "published" || out.PublishedAt == "" || out.Capture.Report.HasPrivateKey != private || out.Capture.Requirements.ChainKnown {
				t.Fatal("publication lost metadata or uncertainty")
			}
			for _, file := range out.Capture.Files {
				if file.Cleanup != certcapture.CleanupPending {
					t.Fatal("publication changed remote cleanup")
				}
			}
			if _, e = f.j.PublishCertificate(ctx, f.a, f.blobs); e == nil {
				t.Fatal("duplicate publication accepted")
			}
			if e = f.j.RecordFailure(ctx, f.i.Metadata().OperationID, "publication"); e == nil {
				t.Fatal("published row failed after ambiguous commit")
			}
			if e = f.st.Close(); e != nil {
				t.Fatal(e)
			}
			f.st, e = Open(f.path)
			if e != nil {
				t.Fatal(e)
			}
			got, e := f.verify(t)
			if e != nil || got.Capture.Metadata != f.i.Metadata() {
				t.Fatal("reopen failed", e)
			}
			if e = f.st.DeleteDevice(ctx, f.binding.DeviceID); e != nil {
				t.Fatal(e)
			}
			got, e = f.verify(t)
			if e != nil || got.Capture.CurrentDeviceID != nil {
				t.Fatal("detached backup unreadable", e)
			}
			if e = f.st.ReconcileCertificateArtifactOffline(ctx, f.i.Metadata().OperationID, f.blobs); e == nil {
				t.Fatal("published backup reconciled")
			}
			if _, e = f.verify(t); e != nil {
				t.Fatal("published content lost", e)
			}
		})
	}
}

type publicationFaultStore struct {
	*blob.Store
	put func(string, io.Reader) (int64, error)
	get func(string, io.Writer) error
}

func (s publicationFaultStore) Put(id string, r io.Reader) (int64, error) {
	if s.put != nil {
		return s.put(id, r)
	}
	return s.Store.Put(id, r)
}
func (s publicationFaultStore) Get(id string, w io.Writer) error {
	if s.get != nil {
		return s.get(id, w)
	}
	return s.Store.Get(id, w)
}

func TestCertificatePublicationFailuresAndReconciliation(t *testing.T) {
	for _, stage := range []string{"claim", "write", "after-write", "readback", "oversize", "lease", "instance", "pin", "metadata"} {
		t.Run(stage, func(t *testing.T) {
			f := newPublicationFixture(t, false)
			ctx := context.Background()
			id := f.i.Metadata().OperationID
			fault := publicationFaultStore{Store: f.blobs}
			sentinel := errors.New("PRIVATE-STORAGE-SENTINEL")
			switch stage {
			case "claim":
				mustCertificateExec(t, f.st, `CREATE TRIGGER reject_claim BEFORE INSERT ON certificate_publication_claims BEGIN SELECT RAISE(ABORT,'PRIVATE-STORAGE-SENTINEL'); END`)
				fault.put = func(string, io.Reader) (int64, error) { t.Fatal("write before durable claim"); return 0, nil }
			case "write":
				fault.put = func(string, io.Reader) (int64, error) { return 0, sentinel }
			case "after-write":
				fault.put = func(id string, r io.Reader) (int64, error) {
					n, e := f.blobs.Put(id, r)
					if e != nil {
						t.Fatal(e)
					}
					return n, sentinel
				}
			case "readback":
				fault.get = func(string, io.Writer) error { return sentinel }
			case "oversize":
				fault.get = func(_ string, w io.Writer) error {
					_, e := io.Copy(w, bytes.NewReader(make([]byte, certcontainer.MaxBytes+1)))
					if e == nil {
						t.Fatal("readback limit bypassed")
					}
					return e
				}
			case "lease":
				fault.get = func(id string, w io.Writer) error { e := f.blobs.Get(id, w); f.release(t); return e }
			case "instance":
				fault.get = func(id string, w io.Writer) error {
					e := f.blobs.Get(id, w)
					mustCertificateExec(t, f.st, `UPDATE devices SET instance_id=? WHERE id=?`, strings.Repeat("a", 32), f.binding.DeviceID)
					return e
				}
			case "pin":
				fault.get = func(id string, w io.Writer) error {
					e := f.blobs.Get(id, w)
					mustCertificateExec(t, f.st, `DELETE FROM known_hosts WHERE device_id=?`, f.binding.DeviceID)
					return e
				}
			case "metadata":
				mustCertificateExec(t, f.st, `CREATE TRIGGER reject_publication BEFORE INSERT ON certificate_backups BEGIN SELECT RAISE(ABORT,'PRIVATE-STORAGE-SENTINEL'); END`)
			}
			if out, e := f.j.publishCertificate(ctx, f.a, fault); e == nil || out.PublishedAt != "" || strings.Contains(e.Error(), "SENTINEL") {
				t.Fatal("failure published or leaked", e)
			}
			if _, e := f.verify(t); e == nil {
				t.Fatal("failed capture is usable")
			}
			f.release(t)
			if e := f.st.ReconcileCertificateArtifactOffline(ctx, id, f.blobs); e != nil {
				t.Fatal(e)
			}
			c, e := f.st.GetCertificateCapture(ctx, id)
			if e != nil || c.State != "failed" {
				t.Fatal("unreconciled", e)
			}
			for _, file := range c.Files {
				if file.Cleanup != certcapture.CleanupPending {
					t.Fatal("local reconciliation changed remote cleanup")
				}
			}
			if e = f.blobs.Get(id, io.Discard); e == nil {
				t.Fatal("reserved final file survived")
			}
		})
	}
}

func TestCertificatePublicationClaimExcludesCompetingWriter(t *testing.T) {
	f := newPublicationFixture(t, false)
	ctx := context.Background()
	id := f.i.Metadata().OperationID
	entered, release := make(chan struct{}), make(chan struct{})
	first := publicationFaultStore{Store: f.blobs, put: func(id string, r io.Reader) (int64, error) { close(entered); <-release; return f.blobs.Put(id, r) }}
	result := make(chan error, 1)
	go func() { _, e := f.j.publishCertificate(ctx, f.a, first); result <- e }()
	<-entered
	second := publicationFaultStore{Store: f.blobs, put: func(string, io.Reader) (int64, error) {
		t.Error("competing writer reached blob")
		return 0, errors.New("unexpected")
	}}
	_, e := f.j.publishCertificate(ctx, f.a, second)
	close(release)
	if e == nil {
		t.Fatal("second claim accepted")
	}
	if e = <-result; e != nil {
		t.Fatal("winner failed", e)
	}
	var count int
	if e = f.st.db.QueryRow(`SELECT count(*) FROM certificate_publication_claims WHERE operation_id=?`, id).Scan(&count); e != nil || count != 1 {
		t.Fatal("claim not retained", e)
	}
}

func TestCertificatePublicationReadbackRejectsCorruptionAndWrongKeys(t *testing.T) {
	f := newPublicationFixture(t, true)
	ctx := context.Background()
	id := f.i.Metadata().OperationID
	if _, e := f.j.PublishCertificate(ctx, f.a, f.blobs); e != nil {
		t.Fatal(e)
	}
	wrong, e := secret.New(bytes.Repeat([]byte{9}, 32))
	if e != nil {
		t.Fatal(e)
	}
	r, e := blob.OpenReadOnly(f.dir, f.box)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.st.VerifyCertificateBackup(ctx, id, r, wrong); e == nil {
		t.Fatal("wrong sealed-password key accepted")
	}
	wrongReader, e := blob.OpenReadOnly(f.dir, wrong)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.st.VerifyCertificateBackup(ctx, id, wrongReader, f.box); e == nil {
		t.Fatal("wrong age key accepted")
	}
	if _, e = f.blobs.Put(id, bytes.NewBufferString("not a certificate")); e != nil {
		t.Fatal(e)
	}
	if _, e = f.verify(t); e == nil {
		t.Fatal("corrupt content accepted")
	}
	if _, e = f.blobs.Put(id, bytes.NewReader(f.data)); e != nil {
		t.Fatal(e)
	}
	if _, e = f.verify(t); e != nil {
		t.Fatal("restored ciphertext unreadable", e)
	}
	sealed, e := f.box.Seal([]byte(strings.Repeat("a", 64)), secret.CertificateCapturePasswordAAD(f.binding.DeviceID, f.binding.InstanceID, id))
	if e != nil {
		t.Fatal(e)
	}
	mustCertificateExec(t, f.st, `UPDATE certificate_captures SET password_sealed=? WHERE operation_id=?`, sealed, id)
	if _, e = f.verify(t); e == nil {
		t.Fatal("wrong container password accepted")
	}
}

type failedCertificateDiscard struct{}

func (failedCertificateDiscard) DiscardReserved(string) error {
	return errors.New("PRIVATE-DELETE-SENTINEL")
}

func TestCertificateReconcileRestartRetryAndTombstone(t *testing.T) {
	f := newPublicationFixture(t, false)
	ctx := context.Background()
	id := f.i.Metadata().OperationID
	if e := f.j.RecordVerified(ctx, f.a); e != nil {
		t.Fatal(e)
	}
	mustCertificateExec(t, f.st, `INSERT INTO certificate_publication_claims VALUES (?,?)`, id, now())
	if _, e := f.blobs.Put(id, bytes.NewReader(f.data)); e != nil {
		t.Fatal(e)
	}
	temp := filepath.Join(f.dir, id[:2], id+".age.tmp")
	if e := os.WriteFile(temp, []byte("partial encrypted bytes"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := f.st.ReconcileCertificateArtifactOffline(ctx, id, f.blobs); e == nil {
		t.Fatal("live lease was not refused")
	}
	f.release(t)
	if e := f.st.reconcileCertificateArtifactOffline(ctx, id, failedCertificateDiscard{}); e == nil || strings.Contains(e.Error(), "SENTINEL") {
		t.Fatal("delete error lost or leaked", e)
	}
	var count int
	if e := f.st.db.QueryRow(`SELECT count(*) FROM certificate_blob_deletions WHERE blob_id=?`, id).Scan(&count); e != nil || count != 1 {
		t.Fatal("retry intent lost", e)
	}
	if e := f.st.Close(); e != nil {
		t.Fatal(e)
	}
	var e error
	f.st, e = Open(f.path)
	if e != nil {
		t.Fatal(e)
	}
	if e = f.st.ReconcileCertificateArtifactOffline(ctx, id, f.blobs); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(temp); !os.IsNotExist(e) {
		t.Fatal("temporary file survived", e)
	}
	ids, e := f.st.ListUnpublishedCertificateCaptures(ctx, "", 1)
	if e != nil || len(ids) != 1 || ids[0] != id {
		t.Fatal("failed tombstone missing", e)
	}
	ids, e = f.st.ListUnpublishedCertificateCaptures(ctx, id, 1)
	if e != nil || len(ids) != 0 {
		t.Fatal("paging failed", e)
	}
	// A deletion lost across a crash is rediscovered from the tombstone,
	// even after its prior queue acknowledgement succeeded.
	if _, e = f.blobs.Put(id, bytes.NewReader(f.data)); e != nil {
		t.Fatal(e)
	}
	if e = f.st.ReconcileCertificateArtifactOffline(ctx, id, f.blobs); e != nil {
		t.Fatal(e)
	}
	if e = f.blobs.Get(id, io.Discard); e == nil {
		t.Fatal("reappeared reserved file survived")
	}
	if _, e = f.st.db.Exec(`DELETE FROM certificate_publication_claims WHERE operation_id=?`, id); e == nil {
		t.Fatal("claim deletion allowed")
	}
}

func TestCertificatePublicationColdCopy(t *testing.T) {
	for _, private := range []bool{false, true} {
		f := newPublicationFixture(t, private)
		id := f.i.Metadata().OperationID
		if _, e := f.j.PublishCertificate(context.Background(), f.a, f.blobs); e != nil {
			t.Fatal(e)
		}
		if e := f.st.Close(); e != nil {
			t.Fatal(e)
		}
		root := t.TempDir()
		db := filepath.Join(root, "copy.db")
		dir := filepath.Join(root, "blobs")
		dest := filepath.Join(dir, id[:2], id+".age")
		if e := os.MkdirAll(filepath.Dir(dest), 0700); e != nil {
			t.Fatal(e)
		}
		for src, dst := range map[string]string{f.path: db, filepath.Join(f.dir, id[:2], id+".age"): dest} {
			raw, e := os.ReadFile(src)
			if e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(dst, raw, 0600); e != nil {
				t.Fatal(e)
			}
		}
		copyStore, e := Open(db)
		if e != nil {
			t.Fatal(e)
		}
		reader, e := blob.OpenReadOnly(dir, f.box)
		if e != nil {
			t.Fatal(e)
		}
		out, e := copyStore.VerifyCertificateBackup(context.Background(), id, reader, f.box)
		copyStore.Close()
		if e != nil || out.Capture.Metadata != f.i.Metadata() || out.Capture.Report.HasPrivateKey != private {
			t.Fatal("cold copy verification", e)
		}
	}
}

func TestCertificateReconcileAcknowledgementRetry(t *testing.T) {
	f := newPublicationFixture(t, false)
	f.release(t)
	id := f.i.Metadata().OperationID
	mustCertificateExec(t, f.st, `CREATE TRIGGER reject_ack BEFORE DELETE ON certificate_blob_deletions BEGIN SELECT RAISE(ABORT,'PRIVATE-ACK'); END`)
	if e := f.st.ReconcileCertificateArtifactOffline(context.Background(), id, f.blobs); e == nil || strings.Contains(e.Error(), "PRIVATE") {
		t.Fatal("ack failure", e)
	}
	var n int
	if e := f.st.db.QueryRow(`SELECT count(*) FROM certificate_blob_deletions WHERE blob_id=?`, id).Scan(&n); e != nil || n != 1 {
		t.Fatal("retry intent missing", e)
	}
	mustCertificateExec(t, f.st, `DROP TRIGGER reject_ack`)
	if e := f.st.ReconcileCertificateArtifactOffline(context.Background(), id, f.blobs); e != nil {
		t.Fatal(e)
	}
}
