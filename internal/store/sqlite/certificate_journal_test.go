package sqlite

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/certcapture"
	"github.com/BlackVS/gonetik/internal/certcontainer"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/secret"
	"golang.org/x/crypto/ssh"
)

type certificateJournalFixture struct {
	st        *Store
	path, pin string
	binding   certcapture.Binding
	box       *secret.Box
	j         *CertificateJournal
	source    certcapture.Source
}

func newCertificateJournalFixture(t *testing.T) *certificateJournalFixture {
	t.Helper()
	ctx := context.Background()
	f := &certificateJournalFixture{path: filepath.Join(t.TempDir(), "journal.db")}
	var e error
	f.st, e = Open(f.path)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { f.st.Close() })
	f.box, e = secret.New(bytes.Repeat([]byte{5}, 32))
	if e != nil {
		t.Fatal(e)
	}
	id, e := f.st.CreateDevice(ctx, domain.Device{Name: "synthetic", Address: "192.0.2.1"})
	if e != nil {
		t.Fatal(e)
	}
	d, e := f.st.GetDevice(ctx, id)
	if e != nil {
		t.Fatal(e)
	}
	f.binding = certcapture.Binding{DeviceID: id, InstanceID: d.InstanceID}
	_, private, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	signer, e := ssh.NewSignerFromKey(private)
	if e != nil {
		t.Fatal(e)
	}
	f.pin = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	if e = f.st.PinHostKey(ctx, id, "ssh-ed25519", f.pin, "synthetic"); e != nil {
		t.Fatal(e)
	}
	if ok, e := f.st.AcquireDeviceLock(ctx, id, "capture-owner", time.Hour); e != nil || !ok {
		t.Fatal("lease", e)
	}
	f.j = f.journal(t, CertificateRequirements{})
	truth := true
	f.source = certcapture.Source{OSVersion: "7.24.2 (stable)", CertificateID: "*1", Name: "synthetic", PinnedHostKey: f.pin, Authority: certcapture.AuthorityUnknown, PrivateKey: &truth, TrustStore: []string{}}
	return f
}
func (f *certificateJournalFixture) journal(t *testing.T, r CertificateRequirements) *CertificateJournal {
	t.Helper()
	j, e := f.st.NewCertificateJournal(f.binding, "capture-owner", f.pin, f.box, r)
	if e != nil {
		t.Fatal(e)
	}
	return j
}
func (f *certificateJournalFixture) intent(t *testing.T, mode certcontainer.Mode) *certcapture.Intent {
	t.Helper()
	der, e := os.ReadFile("../../certcontainer/testdata/rsa.der")
	if e != nil {
		t.Fatal(e)
	}
	i, e := certcapture.NewIntent(f.binding, certcapture.Selection{SHA256: sha256.Sum256(der), Mode: mode})
	if e != nil {
		t.Fatal(e)
	}
	return i
}
func receiptFor(i *certcapture.Intent, role certcapture.Role, data []byte) certcapture.FileReceipt {
	m := i.Metadata()
	name := m.ArtifactName
	if role == certcapture.Probe {
		name = m.ProbeName
	}
	return certcapture.FileReceipt{OperationID: m.OperationID, Role: role, Name: name, RouterID: "**opaque$id-" + string(role), Size: int64(len(data)), SHA256: sha256.Sum256(data)}
}
func mustCertificateExec(t *testing.T, s *Store, query string, args ...any) {
	t.Helper()
	if _, e := s.db.Exec(query, args...); e != nil {
		t.Fatal(e)
	}
}

func TestCertificateJournalPreparationAndAAD(t *testing.T) {
	for _, mode := range []certcontainer.Mode{certcontainer.PublicOnly, certcontainer.PrivateKeyRequired} {
		t.Run(string(rune('0'+mode)), func(t *testing.T) {
			f := newCertificateJournalFixture(t)
			ctx := context.Background()
			i := f.intent(t, mode)
			if e := f.j.Prepare(ctx, i, f.source); e != nil {
				t.Fatal(e)
			}
			if e := f.j.Prepare(ctx, i, f.source); e != nil {
				t.Fatal("idempotent prepare", e)
			}
			c, e := f.st.GetCertificateCapture(ctx, i.Metadata().OperationID)
			if e != nil {
				t.Fatal(e)
			}
			wantFiles := 1
			if mode == certcontainer.PrivateKeyRequired {
				wantFiles = 2
			}
			if c.Metadata != i.Metadata() || c.State != "prepared" || c.Report != nil || len(c.Files) != wantFiles || c.Source.TrustStore == nil || c.Requirements.ChainKnown {
				t.Fatal("preparation lost binding or knowledge")
			}
			var synchronous int
			if e = f.st.db.QueryRow(`PRAGMA synchronous`).Scan(&synchronous); e != nil || synchronous != 2 {
				t.Fatal("preparation did not select FULL", e)
			}
			rows, e := f.st.ListCertificateCaptureSecrets(ctx)
			if e != nil {
				t.Fatal(e)
			}
			if mode == certcontainer.PublicOnly {
				if len(rows) != 0 {
					t.Fatal("public capture stored password")
				}
				return
			}
			password, _ := i.Password()
			aad, _ := i.PasswordAAD()
			if len(rows) != 1 || bytes.Contains(rows[0].Sealed, []byte(password)) {
				t.Fatal("password not sealed")
			}
			plain, e := f.box.Open(rows[0].Sealed, aad)
			if e != nil || string(plain) != password {
				t.Fatal("password binding", e)
			}
			for _, wrong := range [][]byte{secret.CertificateCapturePasswordAAD(f.binding.DeviceID+1, f.binding.InstanceID, i.Metadata().OperationID), secret.CertificateCapturePasswordAAD(f.binding.DeviceID, strings.Repeat("b", 32), i.Metadata().OperationID), secret.CertificateCapturePasswordAAD(f.binding.DeviceID, f.binding.InstanceID, strings.Repeat("c", 32)), secret.BinaryBackupPasswordAAD(f.binding.DeviceID)} {
				if _, e = f.box.Open(rows[0].Sealed, wrong); e == nil {
					t.Fatal("cross-purpose/device/instance/operation AAD accepted")
				}
			}
		})
	}
}

func TestCertificateJournalRequirementsSnapshotAndRejections(t *testing.T) {
	f := newCertificateJournalFixture(t)
	ctx := context.Background()
	r := CertificateRequirements{ChainKnown: true, ChainSHA256: []string{}, ServicesKnown: true, Services: []string{"www"}}
	j := f.journal(t, r)
	r.Services[0] = "changed-after-construction"
	i := f.intent(t, certcontainer.PublicOnly)
	if e := j.Prepare(ctx, i, f.source); e != nil {
		t.Fatal(e)
	}
	c, e := f.st.GetCertificateCapture(ctx, i.Metadata().OperationID)
	if e != nil || !c.Requirements.ChainKnown || !c.Requirements.ServicesKnown || len(c.Requirements.ChainSHA256) != 0 || c.Requirements.Services[0] != "www" {
		t.Fatal("requirements changed or known-empty lost", e)
	}
	for _, r := range []CertificateRequirements{{ChainSHA256: []string{strings.Repeat("a", 64)}}, {Services: []string{"www"}}, {ChainKnown: true, ChainSHA256: []string{"not-a-hash"}}, {ServicesKnown: true, Services: []string{"www", "www"}}} {
		if _, e = f.st.NewCertificateJournal(f.binding, "capture-owner", f.pin, f.box, r); e == nil {
			t.Fatal("ambiguous requirements accepted")
		}
	}
	for _, pin := range []string{"host " + f.pin, f.pin + "\n" + f.pin, "no-port-forwarding " + f.pin} {
		if _, e = f.st.NewCertificateJournal(f.binding, "capture-owner", pin, f.box, CertificateRequirements{}); e == nil {
			t.Fatal("ambiguous SSH key accepted")
		}
	}
}

func TestCertificateJournalPreflightAndAtomicRollback(t *testing.T) {
	for _, failure := range []string{"owner", "expiry", "instance", "pin", "source", "insert"} {
		t.Run(failure, func(t *testing.T) {
			f := newCertificateJournalFixture(t)
			ctx := context.Background()
			i := f.intent(t, certcontainer.PrivateKeyRequired)
			source := f.source
			switch failure {
			case "owner":
				mustCertificateExec(t, f.st, `UPDATE device_locks SET owner='other'`)
			case "expiry":
				mustCertificateExec(t, f.st, `UPDATE device_locks SET expires_at='2000-01-01T00:00:00Z'`)
			case "instance":
				mustCertificateExec(t, f.st, `UPDATE devices SET instance_id=?`, strings.Repeat("a", 32))
			case "pin":
				mustCertificateExec(t, f.st, `DELETE FROM known_hosts`)
			case "source":
				source.PinnedHostKey = "bad-source"
			case "insert":
				mustCertificateExec(t, f.st, `CREATE TRIGGER fail_certificate_role BEFORE INSERT ON certificate_capture_files WHEN NEW.role='probe' BEGIN SELECT RAISE(ABORT,'PRIVATE-SENTINEL'); END;`)
			}
			e := f.j.Prepare(ctx, i, source)
			if e == nil || strings.Contains(e.Error(), "PRIVATE-SENTINEL") {
				t.Fatal("preparation failure escaped or leaked", e)
			}
			for _, table := range []string{"certificate_captures", "certificate_capture_files"} {
				var n int
				if e = f.st.db.QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); e != nil || n != 0 {
					t.Fatal("partial preparation committed", e)
				}
			}
		})
	}
	f := newCertificateJournalFixture(t)
	i := f.intent(t, certcontainer.PublicOnly)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e := f.j.Prepare(ctx, i, f.source); e == nil {
		t.Fatal("cancelled preparation committed")
	}
}

func TestCertificateJournalImmutableReceiptsAndCleanup(t *testing.T) {
	f := newCertificateJournalFixture(t)
	ctx := context.Background()
	i := f.intent(t, certcontainer.PrivateKeyRequired)
	id := i.Metadata().OperationID
	if e := f.j.Prepare(ctx, i, f.source); e != nil {
		t.Fatal(e)
	}
	r := receiptFor(i, certcapture.ArtifactFile, []byte("synthetic content"))
	if e := f.j.RecordCleanup(ctx, id, r.Role, certcapture.CleanupRemoved); !errors.Is(e, ErrCertificateConflict) {
		t.Fatal("removed without receipt", e)
	}
	if e := f.j.Observe(ctx, r); e != nil {
		t.Fatal(e)
	}
	before, _ := f.st.GetCertificateCapture(ctx, id)
	if e := f.j.Observe(ctx, r); e != nil {
		t.Fatal(e)
	}
	after, _ := f.st.GetCertificateCapture(ctx, id)
	if after.Files[0].Revision != before.Files[0].Revision {
		t.Fatal("idempotent observation changed revision")
	}
	for _, field := range []string{"id", "name", "hash", "size", "role"} {
		changed := r
		switch field {
		case "id":
			changed.RouterID = "*replacement"
		case "name":
			changed.Name += ".new"
		case "hash":
			changed.SHA256[0] ^= 1
		case "size":
			changed.Size++
		case "role":
			changed.Role = "foreign"
		}
		if e := f.j.Observe(ctx, changed); e == nil {
			t.Fatal("receipt replacement accepted", field)
		}
	}
	if e := f.j.RecordCleanup(ctx, id, r.Role, certcapture.CleanupChanged); e != nil {
		t.Fatal(e)
	}
	if e := f.j.RecordCleanup(ctx, id, r.Role, certcapture.CleanupPending); !errors.Is(e, ErrCertificateConflict) {
		t.Fatal("terminal state reset", e)
	}
	if e := f.j.RecordCleanup(ctx, id, certcapture.Probe, certcapture.CleanupAbsent); e != nil {
		t.Fatal("unattempted live role", e)
	}
	pending, e := f.st.PendingCertificateCleanup(ctx, 10)
	if e != nil || len(pending) != 1 {
		t.Fatal("changed obligation hidden", e)
	}
	changedSource := f.source
	changedSource.Name = "replacement"
	if e := f.j.Prepare(ctx, i, changedSource); !errors.Is(e, ErrCertificateConflict) {
		t.Fatal("source snapshot overwritten", e)
	}
}

func TestCertificateJournalRestartAndDeviceReplacement(t *testing.T) {
	f := newCertificateJournalFixture(t)
	ctx := context.Background()
	i := f.intent(t, certcontainer.PrivateKeyRequired)
	id := i.Metadata().OperationID
	if e := f.j.Prepare(ctx, i, f.source); e != nil {
		t.Fatal(e)
	}
	r := receiptFor(i, certcapture.ArtifactFile, []byte("synthetic"))
	if e := f.j.Observe(ctx, r); e != nil {
		t.Fatal(e)
	}
	if e := f.st.Close(); e != nil {
		t.Fatal(e)
	}
	var e error
	f.st, e = Open(f.path)
	if e != nil {
		t.Fatal(e)
	}
	f.j = f.journal(t, CertificateRequirements{})
	pending, e := f.st.PendingCertificateCleanup(ctx, 10)
	if e != nil || len(pending) != 1 || pending[0].Files[0].Receipt == nil || pending[0].Files[1].Receipt != nil {
		t.Fatal("restart lost exact/unknown ownership", e)
	}
	if e = f.j.Observe(ctx, r); e != nil {
		t.Fatal("restart rejected identical durable receipt", e)
	}
	unknown := receiptFor(i, certcapture.Probe, []byte("unproven"))
	if e = f.j.Observe(ctx, unknown); !errors.Is(e, ErrCertificateConflict) {
		t.Fatal("restart adopted previously unobserved file", e)
	}
	if e = f.j.RecordCleanup(ctx, id, certcapture.Probe, certcapture.CleanupAbsent); !errors.Is(e, ErrCertificateConflict) {
		t.Fatal("restart closed uncertain absence", e)
	}
	if e = f.st.DeleteDevice(ctx, f.binding.DeviceID); e != nil {
		t.Fatal(e)
	}
	newID, e := f.st.CreateDevice(ctx, domain.Device{Name: "replacement", Address: "192.0.2.2"})
	if e != nil || newID != f.binding.DeviceID {
		t.Fatal("fixture did not reuse numeric id", e)
	}
	if e = f.st.PinHostKey(ctx, newID, "ssh-ed25519", f.pin, "synthetic"); e != nil {
		t.Fatal(e)
	}
	if ok, e := f.st.AcquireDeviceLock(ctx, newID, "capture-owner", time.Hour); e != nil || !ok {
		t.Fatal(e)
	}
	if e = f.j.CheckLease(ctx, f.binding); !errors.Is(e, ErrCertificateLease) {
		t.Fatal("replacement authorized original binding", e)
	}
	if e = f.j.RecordCleanup(ctx, id, r.Role, certcapture.CleanupRemoved); !errors.Is(e, ErrCertificateLease) {
		t.Fatal("replacement authorized old cleanup", e)
	}
	c, e := f.st.GetCertificateCapture(ctx, id)
	if e != nil || c.CurrentDeviceID != nil || c.Metadata.Binding != f.binding {
		t.Fatal("history was lost or rebound", e)
	}
	secrets, e := f.st.ListCertificateCaptureSecrets(ctx)
	if e != nil || len(secrets) != 1 {
		t.Fatal("detached password lost from rotation", e)
	}
}

func TestCertificateJournalVerifiedAndFailureTransitions(t *testing.T) {
	f := newCertificateJournalFixture(t)
	ctx := context.Background()
	i := f.intent(t, certcontainer.PublicOnly)
	id := i.Metadata().OperationID
	data, e := os.ReadFile("../../certcontainer/testdata/rsa-public-modern.p12")
	if e != nil {
		t.Fatal(e)
	}
	a, e := i.VerifyArtifact(data, nil)
	if e != nil {
		t.Fatal(e)
	}
	if e = f.j.Prepare(ctx, i, f.source); e != nil {
		t.Fatal(e)
	}
	if _, e = f.st.db.Exec(`INSERT INTO certificate_backups VALUES (?,?)`, id, now()); e == nil {
		t.Fatal("prepared row became backup")
	}
	if e = f.j.RecordVerified(ctx, a); !errors.Is(e, ErrCertificateConflict) {
		t.Fatal("verification bypassed durable receipt", e)
	}
	if e = f.j.RecordVerified(ctx, nil); !errors.Is(e, ErrCertificateConflict) {
		t.Fatal("nil content verified", e)
	}
	r := receiptFor(i, certcapture.ArtifactFile, data)
	if e = f.j.Observe(ctx, r); e != nil {
		t.Fatal(e)
	}
	if e = f.j.RecordVerified(ctx, a); e != nil {
		t.Fatal(e)
	}
	if e = f.j.RecordVerified(ctx, a); e != nil {
		t.Fatal("verified idempotence", e)
	}
	c, e := f.st.GetCertificateCapture(ctx, id)
	if e != nil || c.State != "verified" || c.Report == nil || c.Report.Selected.SHA256 != i.Metadata().Selection.SHA256 || c.Files[0].Cleanup != certcapture.CleanupPending {
		t.Fatal("verification conflated cleanup/publication", e)
	}
	var n int
	f.st.db.QueryRow(`SELECT count(*) FROM certificate_backups`).Scan(&n)
	if n != 0 {
		t.Fatal("verified journal was published")
	}
	// The publication schema guard is tested without adding a product writer.
	mustCertificateExec(t, f.st, `INSERT INTO certificate_backups VALUES (?,?)`, id, now())
	if e = f.j.RecordFailure(ctx, id, "publication"); !errors.Is(e, ErrCertificateConflict) {
		t.Fatal("published capture changed to failed", e)
	}
	other := f.intent(t, certcontainer.PrivateKeyRequired)
	oid := other.Metadata().OperationID
	if e = f.j.Prepare(ctx, other, f.source); e != nil {
		t.Fatal(e)
	}
	mustCertificateExec(t, f.st, `CREATE TRIGGER fail_certificate_queue BEFORE INSERT ON certificate_blob_deletions BEGIN SELECT RAISE(ABORT,'PRIVATE-SENTINEL'); END;`)
	if e = f.j.RecordFailure(ctx, oid, "capture"); e == nil || strings.Contains(e.Error(), "PRIVATE-SENTINEL") {
		t.Fatal("queue failure leaked", e)
	}
	c, _ = f.st.GetCertificateCapture(ctx, oid)
	if c.State != "prepared" {
		t.Fatal("failure state committed without deletion intent")
	}
	mustCertificateExec(t, f.st, `DROP TRIGGER fail_certificate_queue`)
	if e = f.j.RecordFailure(ctx, oid, "interrupted"); e != nil {
		t.Fatal(e)
	}
	if e = f.j.RecordFailure(ctx, oid, "interrupted"); e != nil {
		t.Fatal(e)
	}
	if e = f.j.RecordFailure(ctx, oid, "capture"); !errors.Is(e, ErrCertificateConflict) {
		t.Fatal("failure history rewritten", e)
	}
	f.st.db.QueryRow(`SELECT count(*) FROM certificate_blob_deletions WHERE blob_id=?`, other.Metadata().BlobID).Scan(&n)
	if n != 1 {
		t.Fatal("unpublished reservation not queued")
	}
	if _, e = f.st.db.Exec(`INSERT INTO certificate_backups VALUES (?,?)`, oid, now()); e == nil {
		t.Fatal("failed capture became backup")
	}
}

func TestCertificateJournalMutationAuthorizationAndSchema(t *testing.T) {
	f := newCertificateJournalFixture(t)
	ctx := context.Background()
	i := f.intent(t, certcontainer.PrivateKeyRequired)
	id := i.Metadata().OperationID
	if e := f.j.Prepare(ctx, i, f.source); e != nil {
		t.Fatal(e)
	}
	for _, query := range []string{`UPDATE certificate_captures SET password_sealed=NULL`, `UPDATE certificate_captures SET device_instance_id='changed'`, `UPDATE certificate_captures SET source_json='{}'`, `UPDATE certificate_captures SET state='published'`, `UPDATE certificate_capture_files SET router_id='*partial'`} {
		if _, e := f.st.db.Exec(query); e == nil {
			t.Fatal("schema accepted invalid binding or state", query)
		}
	}
	mustCertificateExec(t, f.st, `UPDATE device_locks SET owner='another-owner'`)
	r := receiptFor(i, certcapture.ArtifactFile, []byte("synthetic"))
	for _, action := range []func() error{func() error { return f.j.Observe(ctx, r) }, func() error { return f.j.RecordCleanup(ctx, id, r.Role, certcapture.CleanupAbsent) }, func() error { return f.j.RecordFailure(ctx, id, "capture") }} {
		if e := action(); !errors.Is(e, ErrCertificateLease) {
			t.Fatal("mutation did not recheck lease", e)
		}
	}
}

func TestCertificateJournalConcurrentReceiptCAS(t *testing.T) {
	f := newCertificateJournalFixture(t)
	ctx := context.Background()
	i := f.intent(t, certcontainer.PublicOnly)
	if e := f.j.Prepare(ctx, i, f.source); e != nil {
		t.Fatal(e)
	}
	other, e := Open(f.path)
	if e != nil {
		t.Fatal(e)
	}
	defer other.Close()
	j, e := other.NewCertificateJournal(f.binding, "capture-owner", f.pin, f.box, CertificateRequirements{})
	if e != nil {
		t.Fatal(e)
	}
	if e = j.Prepare(ctx, i, f.source); e != nil {
		t.Fatal(e)
	}
	r1 := receiptFor(i, certcapture.ArtifactFile, []byte("first"))
	r2 := r1
	r2.RouterID = "*replacement"
	var wg sync.WaitGroup
	start := make(chan struct{})
	errs := make([]error, 2)
	for n, pair := range []struct {
		j *CertificateJournal
		r certcapture.FileReceipt
	}{{f.j, r1}, {j, r2}} {
		wg.Add(1)
		go func(n int, pair struct {
			j *CertificateJournal
			r certcapture.FileReceipt
		}) {
			defer wg.Done()
			<-start
			errs[n] = pair.j.Observe(ctx, pair.r)
		}(n, pair)
	}
	close(start)
	wg.Wait()
	success := 0
	for _, e := range errs {
		if e == nil {
			success++
		}
	}
	if success != 1 {
		t.Fatal("competing observations did not select one immutable receipt", errs)
	}
	c, e := f.st.GetCertificateCapture(ctx, i.Metadata().OperationID)
	if e != nil || c.Files[0].Receipt == nil {
		t.Fatal(e)
	}
	got := *c.Files[0].Receipt
	if got != r1 && got != r2 {
		t.Fatal("partial receipt committed")
	}
	if e = f.j.Observe(ctx, got); e != nil {
		t.Fatal("winning receipt not idempotent", e)
	}
}
