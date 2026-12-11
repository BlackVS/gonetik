package sqlite

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/certcapture"
	"github.com/BlackVS/gonetik/internal/certcontainer"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/secret"
)

func recoveryPayloadFixture(t *testing.T, s *Store) (*RecoveryStorage, string, RecoveryCatalog, RecoveryPreparation) {
	t.Helper()
	box, err := secret.New(bytes.Repeat([]byte{0x24}, 32))
	recoveryOK(t, err)
	r, err := s.OpenRecoveryStorage(box)
	recoveryOK(t, err)
	ctx, release := recoveryGuard(t, s)
	defer release()
	id, err := s.CreateRecoveryOperation(ctx)
	recoveryOK(t, err)
	payload := []byte("synthetic recovery payload")
	hash := sha256.Sum256(payload)
	file, err := r.Stage(ctx, id, 1, bytes.NewReader(payload), int64(len(payload)), hex.EncodeToString(hash[:]))
	recoveryOK(t, err)
	device, err := blob.NewID()
	recoveryOK(t, err)
	artifact, err := blob.NewID()
	recoveryOK(t, err)
	c := RecoveryCatalog{Format: 1, Devices: []RecoveryDevice{{ID: device, OriginalID: 1, InstanceID: strings.Repeat("a", 32), Name: "original router"}}, Artifacts: []RecoveryArtifact{{ID: artifact, DeviceID: device, Member: "devices/1/binary.backup", Kind: "binary", BlobID: file.BlobID, OriginalID: 1, Bytes: file.Bytes, SHA256: file.SHA256}}, Sources: []RecoverySource{{Kind: "local"}}}
	p := RecoveryPreparation{ArchiveDigest: strings.Repeat("b", 64), ArchiveBytes: 1000}
	return r, id, c, p
}

type recoveryPausedWriter struct {
	entered chan struct{}
	proceed chan struct{}
	once    sync.Once
}

func (w *recoveryPausedWriter) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.entered); <-w.proceed })
	return len(p), nil
}

func TestRecoveryPayloadReaderFencesDeletion(t *testing.T) {
	s := openTest(t)
	r, id, c, p := recoveryPayloadFixture(t, s)
	preview := prepareRecoveryPayload(t, r, id, c, p)
	recoveryOK(t, r.Commit(context.Background(), id, 2, preview))
	guard, release := recoveryGuard(t, s)
	recoveryOK(t, s.SetRecoveryProtection(guard, id, 3, false))
	release()
	w := &recoveryPausedWriter{entered: make(chan struct{}), proceed: make(chan struct{})}
	unblock := sync.OnceFunc(func() { close(w.proceed) })
	defer unblock()
	readDone := make(chan error, 1)
	go func() { readDone <- r.Read(context.Background(), id, c.Artifacts[0].ID, w, nil) }()
	select {
	case <-w.entered:
	case err := <-readDone:
		t.Fatal("reader failed before output", err)
	case <-time.After(time.Minute):
		t.Fatal("reader did not start")
	}
	guard, release = recoveryGuard(t, s)
	defer release()
	deadline, cancel := context.WithTimeout(guard, 50*time.Millisecond)
	err := s.StartRecoveryCleanup(deadline, id, 4, "deleted")
	cancel()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("deletion crossed active reader", err)
	}
	unblock()
	recoveryOK(t, <-readDone)
	recoveryOK(t, s.StartRecoveryCleanup(guard, id, 4, "deleted"))
	recoveryOK(t, r.Cleanup(guard, id, 5))
}

func prepareRecoveryPayload(t *testing.T, r *RecoveryStorage, id string, c RecoveryCatalog, p RecoveryPreparation) string {
	t.Helper()
	preview, err := r.Prepare(context.Background(), id, 1, p, c, map[string][]byte{c.Artifacts[0].ID: []byte("synthetic-password")})
	recoveryOK(t, err)
	return preview
}

func TestRecoveryPayloadLifecycle(t *testing.T) {
	s := openTest(t)
	r, id, c, p := recoveryPayloadFixture(t, s)
	ctx := context.Background()
	preview := prepareRecoveryPayload(t, r, id, c, p)
	guarded, releaseGuard := recoveryGuard(t, s)
	recoveryConflict(t, s.CommitRecoveryOperation(guarded, id, 2, preview))
	releaseGuard()
	if err := r.Read(ctx, id, c.Artifacts[0].ID, io.Discard, nil); !errors.Is(err, ErrRecoveryNotFound) {
		t.Fatal(err)
	}
	recoveryConflict(t, r.Commit(ctx, id, 2, strings.Repeat("c", 64)))
	recoveryOK(t, r.Commit(ctx, id, 2, preview))
	var output bytes.Buffer
	recoveryOK(t, r.Read(ctx, id, c.Artifacts[0].ID, &output, func(password []byte) error {
		if string(password) != "synthetic-password" {
			t.Fatal("password mismatch")
		}
		return nil
	}))
	if output.String() != "synthetic recovery payload" {
		t.Fatal("payload mismatch")
	}
	collection, err := r.Collection(ctx, id)
	recoveryOK(t, err)
	if !collection.Operation.Protected || collection.Catalog.Devices[0].Name != "original router" {
		t.Fatal("provenance lost")
	}
	guard, release := recoveryGuard(t, s)
	recoveryConflict(t, s.StartRecoveryCleanup(guard, id, 3, "deleted"))
	recoveryOK(t, s.SetRecoveryProtection(guard, id, 3, false))
	recoveryOK(t, s.StartRecoveryCleanup(guard, id, 4, "deleted"))
	release()
	if err := r.Read(ctx, id, c.Artifacts[0].ID, io.Discard, nil); !errors.Is(err, ErrRecoveryNotFound) {
		t.Fatal(err)
	}
	recoveryOK(t, r.Cleanup(ctx, id, 5))
	var count int
	recoveryOK(t, s.db.QueryRow(`SELECT count(*) FROM recovery_secrets`).Scan(&count))
	if count != 0 {
		t.Fatal("deleted password retained")
	}
	recoveryOK(t, s.db.QueryRow(`SELECT count(*) FROM recovery_catalog`).Scan(&count))
	if count != 0 {
		t.Fatal("deleted full catalog retained")
	}
	recoveryOK(t, s.db.QueryRow(`SELECT count(*) FROM recovery_files WHERE operation_id=?`, id).Scan(&count))
	if count != 1 {
		t.Fatal("ownership tombstone lost")
	}
	devices, err := s.ListDevices(ctx)
	recoveryOK(t, err)
	if len(devices) != 0 {
		t.Fatal("import enrolled a device")
	}
}

func TestRecoveryPayloadLookupErrors(t *testing.T) {
	s := openTest(t)
	for _, id := range []string{"invalid", strings.Repeat("a", 32)} {
		if _, err := s.RecoveryOperation(context.Background(), id); !errors.Is(err, ErrRecoveryNotFound) {
			t.Fatal("missing record", err)
		}
	}
	recoveryOK(t, s.Close())
	if _, err := s.RecoveryOperation(context.Background(), strings.Repeat("a", 32)); !errors.Is(err, ErrRecoveryStorage) {
		t.Fatal("database failure confused with missing record", err)
	}
}

func TestRecoveryPayloadSourceRetryAndLimits(t *testing.T) {
	s := openTest(t)
	r, id, c, p := recoveryPayloadFixture(t, s)
	unused, _ := blob.NewID()
	invalid := c
	invalid.Devices = append(append([]RecoveryDevice{}, c.Devices...), RecoveryDevice{ID: unused, OriginalID: 9, InstanceID: strings.Repeat("f", 32)})
	if validateRecoveryCatalog(invalid) == nil {
		t.Fatal("unused device entered frozen association plan")
	}
	preview := prepareRecoveryPayload(t, r, id, c, p)
	recoveryOK(t, r.Commit(context.Background(), id, 2, preview))
	source := RecoverySource{Kind: "s3-asserted", Endpoint: "https://storage.invalid", Region: "us-east-1", Bucket: "recovery", Key: "copy", Version: "1"}
	for i := range 99 {
		source.Key = "copy-" + strconv.Itoa(i)
		recoveryOK(t, r.AddSource(context.Background(), id, 3, source))
	}
	recoveryOK(t, r.AddSource(context.Background(), id, 3, source))
	source.Key = "overflow"
	recoveryConflict(t, r.AddSource(context.Background(), id, 3, source))
	source.Endpoint = "https://credential:secret@storage.invalid"
	if err := r.AddSource(context.Background(), id, 3, source); !errors.Is(err, ErrRecoveryIntegrity) {
		t.Fatal("credential-bearing source accepted", err)
	}
	collection, err := r.Collection(context.Background(), id)
	recoveryOK(t, err)
	if len(collection.Sources) != 100 {
		t.Fatal("source count", len(collection.Sources))
	}
}

func TestRecoveryPayloadCertificateProvenance(t *testing.T) {
	s := openTest(t)
	box, err := secret.New(bytes.Repeat([]byte{0x19}, 32))
	recoveryOK(t, err)
	r, err := s.OpenRecoveryStorage(box)
	recoveryOK(t, err)
	ctx, release := recoveryGuard(t, s)
	defer release()
	id, err := s.CreateRecoveryOperation(ctx)
	recoveryOK(t, err)
	data, err := os.ReadFile("../../certcontainer/testdata/rsa-modern.p12")
	recoveryOK(t, err)
	der, err := os.ReadFile("../../certcontainer/testdata/rsa.der")
	recoveryOK(t, err)
	selected := sha256.Sum256(der)
	const password = "gonetik-synthetic-only"
	report, err := certcontainer.Verify(data, password, selected, certcontainer.PrivateKeyRequired)
	recoveryOK(t, err)
	f, err := r.Stage(ctx, id, 1, bytes.NewReader(data), int64(len(data)), hex.EncodeToString(report.SHA256[:]))
	recoveryOK(t, err)
	device, _ := blob.NewID()
	artifact, _ := blob.NewID()
	original, _ := blob.NewID()
	cert := &RecoveryCertificate{OperationID: original, InstanceID: strings.Repeat("a", 32), DeviceID: 7, Detached: true, Selection: certcapture.Selection{SHA256: selected, Mode: certcontainer.PrivateKeyRequired}, Report: report, Requirements: CertificateRequirements{ChainKnown: false, ServicesKnown: false}}
	c := RecoveryCatalog{Format: 2, Devices: []RecoveryDevice{{ID: device, OriginalID: 7, InstanceID: cert.InstanceID}}, Artifacts: []RecoveryArtifact{{ID: artifact, DeviceID: device, Member: "certificates/" + original + ".p12", Kind: "certificate", BlobID: f.BlobID, Bytes: f.Bytes, SHA256: f.SHA256, Certificate: cert}}, Sources: []RecoverySource{{Kind: "local"}}}
	preview, err := r.Prepare(ctx, id, 1, RecoveryPreparation{ArchiveDigest: strings.Repeat("d", 64), ArchiveBytes: 10000}, c, map[string][]byte{artifact: []byte(password)})
	recoveryOK(t, err)
	recoveryOK(t, r.Commit(ctx, id, 2, preview))
	collection, err := r.Collection(ctx, id)
	recoveryOK(t, err)
	got := collection.Catalog.Artifacts[0].Certificate
	if !got.Detached || got.OperationID != original || got.Report.Selected != report.Selected || got.Requirements.ChainKnown || got.Requirements.ServicesKnown {
		t.Fatal("certificate provenance or unknown context lost")
	}
	var exported bytes.Buffer
	recoveryOK(t, r.Read(ctx, id, artifact, &exported, func(p []byte) error {
		_, err := certcontainer.Verify(exported.Bytes(), string(p), selected, certcontainer.PrivateKeyRequired)
		return err
	}))
}

func TestRecoveryPayloadCancellationAndCollision(t *testing.T) {
	s := openTest(t)
	r, id, c, p := recoveryPayloadFixture(t, s)
	preview := prepareRecoveryPayload(t, r, id, c, p)
	recoveryOK(t, r.Commit(context.Background(), id, 2, preview))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := r.Read(ctx, id, c.Artifacts[0].ID, io.Discard, nil); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled read", err)
	}
	if r.unusedFile(c.Artifacts[0].BlobID) {
		t.Fatal("existing ciphertext considered unused")
	}
	guard, release := recoveryGuard(t, s)
	defer release()
	newID, err := s.CreateRecoveryOperation(guard)
	recoveryOK(t, err)
	_, err = s.reserveRecoveryFile(guard, newID, 1, func(string) bool { return false })
	recoveryConflict(t, err)
	files, err := s.RecoveryFiles(guard, newID, "", 100)
	recoveryOK(t, err)
	if len(files) != 0 {
		t.Fatal("collision acquired cleanup ownership")
	}
	var rows int
	recoveryOK(t, s.db.QueryRow(`SELECT count(*) FROM binary_backups`).Scan(&rows))
	if rows != 0 {
		t.Fatal("recovery entered live retention")
	}
}

func TestRecoveryPayloadCorruptionAndBinding(t *testing.T) {
	s := openTest(t)
	r, id, c, p := recoveryPayloadFixture(t, s)
	preview := prepareRecoveryPayload(t, r, id, c, p)
	a := c.Artifacts[0]
	var sealed []byte
	recoveryOK(t, s.db.QueryRow(`SELECT sealed FROM recovery_secrets WHERE artifact_id=?`, a.ID).Scan(&sealed))
	wrong, err := r.box.Seal([]byte("wrong-binding"), secret.RecoveryAAD(id, a.ID, "binary-password", strings.Repeat("f", 64), a.Member))
	recoveryOK(t, err)
	_, err = s.db.Exec(`UPDATE recovery_secrets SET sealed=? WHERE artifact_id=?`, wrong, a.ID)
	recoveryOK(t, err)
	if err := r.Commit(context.Background(), id, 2, preview); !errors.Is(err, ErrRecoveryIntegrity) {
		t.Fatal(err)
	}
	_, err = s.db.Exec(`UPDATE recovery_secrets SET sealed=? WHERE artifact_id=?`, sealed, a.ID)
	recoveryOK(t, err)
	file := filepath.Join(s.RecoveryBlobDir(), a.BlobID[:2], a.BlobID)
	// Derive the actual retained path from the single shard entry.
	entries, err := os.ReadDir(filepath.Dir(file))
	recoveryOK(t, err)
	if len(entries) != 1 {
		t.Fatal("unexpected shard fixture")
	}
	file = filepath.Join(filepath.Dir(file), entries[0].Name())
	data, err := os.ReadFile(file)
	recoveryOK(t, err)
	recoveryOK(t, os.WriteFile(file, data[:len(data)-1], 0600))
	if err := r.Commit(context.Background(), id, 2, preview); !errors.Is(err, ErrRecoveryIntegrity) {
		t.Fatal(err)
	}
	op, err := s.RecoveryOperation(context.Background(), id)
	recoveryOK(t, err)
	if op.State != "prepared" {
		t.Fatal("corrupt import visible")
	}
	recoveryOK(t, os.WriteFile(file, data, 0600))
	recoveryOK(t, r.Commit(context.Background(), id, 2, preview))
}

func TestRecoveryPayloadStaleAssociation(t *testing.T) {
	s := openTest(t)
	r, id, c, p := recoveryPayloadFixture(t, s)
	live, err := s.CreateDevice(context.Background(), domain.Device{Name: "destination", Address: "192.0.2.1"})
	recoveryOK(t, err)
	var instance string
	recoveryOK(t, s.db.QueryRow(`SELECT instance_id FROM devices WHERE id=?`, live).Scan(&instance))
	c.Devices[0].Association = RecoveryAssociation{DeviceID: live, InstanceID: instance, MismatchAcknowledged: true}
	preview := prepareRecoveryPayload(t, r, id, c, p)
	_, err = s.db.Exec(`UPDATE devices SET instance_id=? WHERE id=?`, strings.Repeat("f", 32), live)
	recoveryOK(t, err)
	recoveryConflict(t, r.Commit(context.Background(), id, 2, preview))
	_, err = s.db.Exec(`UPDATE devices SET instance_id=? WHERE id=?`, instance, live)
	recoveryOK(t, err)
	recoveryOK(t, r.Commit(context.Background(), id, 2, preview))
	recoveryOK(t, s.DeleteDevice(context.Background(), live))
	collection, err := r.Collection(context.Background(), id)
	recoveryOK(t, err)
	if len(collection.Links) != 1 || collection.Links[0].DeviceID != 0 || collection.Catalog.Devices[0].Association.DeviceID != live {
		t.Fatal("live deletion changed frozen provenance or retained association")
	}
	recoveryConflict(t, r.Associate(context.Background(), id, 3, c.Devices[0].ID, RecoveryAssociation{DeviceID: live, InstanceID: instance, MismatchAcknowledged: true}))
	recoveryOK(t, r.Read(context.Background(), id, c.Artifacts[0].ID, io.Discard, nil))
}

func TestRecoveryPayloadDuplicateAndConcurrentCommit(t *testing.T) {
	s := openTest(t)
	r, id, c, p := recoveryPayloadFixture(t, s)
	preview := prepareRecoveryPayload(t, r, id, c, p)
	expected, err := readRecoveryCatalog(context.Background(), s.db, id)
	recoveryOK(t, err)
	_, id2, c2, p2 := recoveryPayloadFixture(t, s)
	_, err = r.Prepare(context.Background(), id2, 1, p2, c2, map[string][]byte{c2.Artifacts[0].ID: []byte("synthetic-password")})
	if !errors.Is(err, ErrRecoveryDuplicate) {
		t.Fatal(err)
	}
	var duplicate *RecoveryDuplicate
	if !errors.As(err, &duplicate) || duplicate.OperationID != id || duplicate.State != "prepared" {
		t.Fatal("retry lost prior outcome")
	}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	start := make(chan struct{})
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			results <- r.Commit(context.Background(), id, 2, preview)
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	success := 0
	for err := range results {
		if err == nil {
			success++
		} else if !errors.Is(err, context.DeadlineExceeded) {
			recoveryConflict(t, err)
		}
	}
	if success != 1 {
		t.Fatal("commit count", success)
	}
	// A loser may exhaust the bounded coordination wait while the winner verifies
	// payloads. Once the winner finishes, the same stale request must conflict.
	recoveryConflict(t, r.Commit(context.Background(), id, 2, preview))
	assertRecoveryCommittedOnce(t, r, id, preview, expected)
	var catalogs int
	recoveryOK(t, s.db.QueryRow(`SELECT count(*) FROM recovery_catalog`).Scan(&catalogs))
	if catalogs != 1 {
		t.Fatal("failed preparation retained metadata")
	}
}

func TestRecoveryPayloadCommitCoordinationTimeout(t *testing.T) {
	s := openTest(t)
	r, id, c, p := recoveryPayloadFixture(t, s)
	preview := prepareRecoveryPayload(t, r, id, c, p)
	expected, err := readRecoveryCatalog(context.Background(), s.db, id)
	recoveryOK(t, err)
	before, err := s.RecoveryOperation(context.Background(), id)
	recoveryOK(t, err)

	// Establish the winning owner before the contender starts and keep ownership
	// until the contender's deadline has expired, independent of scheduling speed.
	winner, release := recoveryGuard(t, s)
	defer release()
	contender, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err = r.Commit(contender, id, 2, preview); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("held recovery guard did not bound the contender: %v", err)
	}
	after, err := s.RecoveryOperation(context.Background(), id)
	recoveryOK(t, err)
	if after != before || after.State != "prepared" || after.Revision != 2 {
		t.Fatal("timed-out contender changed the prepared operation")
	}
	catalog, err := readRecoveryCatalog(context.Background(), s.db, id)
	recoveryOK(t, err)
	if !reflect.DeepEqual(catalog, expected) {
		t.Fatal("timed-out contender changed the catalog")
	}
	var audits int
	recoveryOK(t, s.db.QueryRow(`SELECT count(*) FROM audit_log WHERE action='recovery.commit'`).Scan(&audits))
	if audits != 0 {
		t.Fatal("timed-out contender recorded a commit")
	}
	recoveryOK(t, r.Commit(winner, id, 2, preview))
	release()
	recoveryConflict(t, r.Commit(context.Background(), id, 2, preview))
	assertRecoveryCommittedOnce(t, r, id, preview, expected)
}

func assertRecoveryCommittedOnce(t *testing.T, r *RecoveryStorage, id, preview string, expected RecoveryCatalog) {
	t.Helper()
	collection, err := r.Collection(context.Background(), id)
	recoveryOK(t, err)
	if collection.Operation.State != "committed" || collection.Operation.Revision != 3 || collection.Operation.PreviewDigest != preview {
		t.Fatal("commit did not make exactly one state transition")
	}
	if !reflect.DeepEqual(collection.Catalog, expected) {
		t.Fatal("commit changed the prepared catalog")
	}
	var audits int
	recoveryOK(t, r.store.db.QueryRow(`SELECT count(*) FROM audit_log WHERE action='recovery.commit'`).Scan(&audits))
	if audits != 1 {
		t.Fatal("commit audit count", audits)
	}
	var auditID string
	recoveryOK(t, r.store.db.QueryRow(`SELECT json_extract(detail,'$.operation_id') FROM audit_log WHERE action='recovery.commit'`).Scan(&auditID))
	if auditID != id {
		t.Fatal("commit audit refers to a different operation")
	}
}

func TestRecoveryPayloadStageFailureAndReopen(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "gonetik.db")
	s, err := Open(db)
	recoveryOK(t, err)
	r, id, c, p := recoveryPayloadFixture(t, s)
	preview := prepareRecoveryPayload(t, r, id, c, p)
	box := r.box
	recoveryOK(t, s.Close())
	s, err = Open(db)
	recoveryOK(t, err)
	defer s.Close()
	r, err = s.OpenRecoveryStorage(box)
	recoveryOK(t, err)
	recoveryOK(t, r.Commit(context.Background(), id, 2, preview))
	recoveryOK(t, r.Read(context.Background(), id, c.Artifacts[0].ID, io.Discard, nil))
	ctx, release := recoveryGuard(t, s)
	defer release()
	bad, err := s.CreateRecoveryOperation(ctx)
	recoveryOK(t, err)
	_, err = r.Stage(ctx, bad, 1, strings.NewReader("too long"), 1, strings.Repeat("0", 64))
	if !errors.Is(err, ErrRecoveryIntegrity) {
		t.Fatal(err)
	}
	files, err := s.RecoveryFiles(ctx, bad, "", 100)
	recoveryOK(t, err)
	if len(files) != 1 || files[0].State != "reserved" {
		t.Fatal("failed write lost ownership")
	}
	recoveryOK(t, s.StartRecoveryCleanup(ctx, bad, 1, "failed"))
	recoveryOK(t, r.Cleanup(ctx, bad, 2))
	recoveryOK(t, r.Read(ctx, id, c.Artifacts[0].ID, io.Discard, nil))
}
