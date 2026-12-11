package jobs

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/certcapture"
	"github.com/BlackVS/gonetik/internal/certcontainer"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"golang.org/x/crypto/ssh"
)

func TestRotateCertificateCapturesResumesAcrossAllStatesAndDeletion(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "journal.db")
	keyPath := filepath.Join(dir, "master.key")
	blobDir := filepath.Join(dir, "blobs")
	oldBox, e := secret.LoadOrCreate(keyPath)
	if e != nil {
		t.Fatal(e)
	}
	oldKey, e := os.ReadFile(keyPath)
	if e != nil {
		t.Fatal(e)
	}
	st, e := sqlite.OpenForRotation(context.Background(), path)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { st.Close() }()
	id, e := st.CreateDevice(ctx, domain.Device{Name: "rotation-fixture", Address: "192.0.2.1"})
	if e != nil {
		t.Fatal(e)
	}
	d, e := st.GetDevice(ctx, id)
	if e != nil {
		t.Fatal(e)
	}
	binding := certcapture.Binding{DeviceID: id, InstanceID: d.InstanceID}
	_, private, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	signer, e := ssh.NewSignerFromKey(private)
	if e != nil {
		t.Fatal(e)
	}
	pin := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	if e = st.PinHostKey(ctx, id, "ssh-ed25519", pin, "synthetic"); e != nil {
		t.Fatal(e)
	}
	if ok, e := st.AcquireDeviceLock(ctx, id, "rotation-fixture", time.Hour); e != nil || !ok {
		t.Fatal(e)
	}
	j, e := st.NewCertificateJournal(binding, "rotation-fixture", pin, oldBox, sqlite.CertificateRequirements{})
	if e != nil {
		t.Fatal(e)
	}
	passwords := map[string]string{}
	states := map[string]string{}
	for range 4 {
		i, e := certcapture.NewIntent(binding, certcapture.Selection{SHA256: [32]byte{1}, Mode: certcontainer.PrivateKeyRequired})
		if e != nil {
			t.Fatal(e)
		}
		if e = j.Prepare(ctx, i, certcapture.Source{OSVersion: "7.24.2", CertificateID: "*1", PinnedHostKey: pin}); e != nil {
			t.Fatal(e)
		}
		passwords[i.Metadata().OperationID], _ = i.Password()
	}
	public, e := certcapture.NewIntent(binding, certcapture.Selection{SHA256: [32]byte{2}, Mode: certcontainer.PublicOnly})
	if e != nil {
		t.Fatal(e)
	}
	if e = j.Prepare(ctx, public, certcapture.Source{OSVersion: "7.24.2", CertificateID: "*2", PinnedHostKey: pin}); e != nil {
		t.Fatal(e)
	}
	rows, e := st.ListCertificateCaptureSecrets(ctx)
	if e != nil || len(rows) != 4 {
		t.Fatal("secret enumeration", e)
	}
	if e = j.RecordFailure(ctx, rows[1].OperationID, "capture"); e != nil {
		t.Fatal(e)
	}
	// Seed the future publisher's durable states directly. This fixture tests
	// state-independent rotation, not verification or encrypted publication.
	db, e := sql.Open("sqlite", path+"?_pragma=foreign_keys(1)")
	if e != nil {
		t.Fatal(e)
	}
	for _, n := range []int{2, 3} {
		if _, e = db.Exec(`UPDATE certificate_captures SET state='verified',report_json='{}',verified_at=?,revision=revision+1 WHERE operation_id=?`, time.Now().UTC().Format(time.RFC3339), rows[n].OperationID); e != nil {
			t.Fatal(e)
		}
	}
	if _, e = db.Exec(`INSERT INTO certificate_backups VALUES (?,?)`, rows[3].OperationID, time.Now().UTC().Format(time.RFC3339)); e != nil {
		t.Fatal(e)
	}
	db.Close()
	if e = st.DeleteDevice(ctx, id); e != nil {
		t.Fatal(e)
	}
	for _, r := range rows {
		c, e := st.GetCertificateCapture(ctx, r.OperationID)
		if e != nil || c.CurrentDeviceID != nil {
			t.Fatal(e)
		}
		states[r.OperationID] = c.State
	}
	if states[rows[0].OperationID] != "prepared" || states[rows[1].OperationID] != "failed" || states[rows[2].OperationID] != "verified" || states[rows[3].OperationID] != "published" {
		t.Fatal("fixture states")
	}
	oldBlobs, e := blob.New(blobDir, oldBox)
	if e != nil {
		t.Fatal(e)
	}
	blobBytes, e := os.ReadFile("../certcontainer/testdata/rsa-public-modern.p12")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = oldBlobs.Put(rows[3].OperationID, bytes.NewReader(blobBytes)); e != nil {
		t.Fatal(e)
	}
	corrupt := bytes.Repeat([]byte{7}, 48)
	if e = st.CompareAndSwapCertificateSecret(ctx, rows[1], corrupt); e != nil {
		t.Fatal(e)
	}
	if e = st.CompareAndSwapCertificateSecret(ctx, rows[1], corrupt); !errors.Is(e, sqlite.ErrCertificateConflict) {
		t.Fatal("stale cipher CAS accepted", e)
	}
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	if e = RotateMasterKey(ctx, st, blobDir, keyPath, logger); e == nil {
		t.Fatal("corrupt certificate password allowed key activation")
	}
	current, e := os.ReadFile(keyPath)
	if e != nil || !bytes.Equal(current, oldKey) {
		t.Fatal("old key changed after partial failure", e)
	}
	rotating, e := os.ReadFile(keyPath + ".rotating")
	if e != nil {
		t.Fatal("resumable key was lost", e)
	}
	newBox, e := secret.New(rotating)
	if e != nil {
		t.Fatal(e)
	}
	partial, e := st.ListCertificateCaptureSecrets(ctx)
	if e != nil {
		t.Fatal(e)
	}
	aad := secret.CertificateCapturePasswordAAD(partial[0].Binding.DeviceID, partial[0].Binding.InstanceID, partial[0].OperationID)
	if plain, e := newBox.Open(partial[0].Sealed, aad); e != nil || string(plain) != passwords[partial[0].OperationID] {
		t.Fatal("earlier row did not commit before interruption", e)
	}
	aad = secret.CertificateCapturePasswordAAD(partial[1].Binding.DeviceID, partial[1].Binding.InstanceID, partial[1].OperationID)
	repaired, e := oldBox.Seal([]byte(passwords[partial[1].OperationID]), aad)
	if e != nil {
		t.Fatal(e)
	}
	if e = st.CompareAndSwapCertificateSecret(ctx, partial[1], repaired); e != nil {
		t.Fatal(e)
	}
	if e = st.Close(); e != nil {
		t.Fatal(e)
	}
	st, e = sqlite.OpenForRotation(context.Background(), path)
	if e != nil {
		t.Fatal(e)
	}
	if e = RotateMasterKey(ctx, st, blobDir, keyPath, logger); e != nil {
		t.Fatal("resume after reopen", e)
	}
	current, e = os.ReadFile(keyPath)
	if e != nil || !bytes.Equal(current, rotating) {
		t.Fatal("resume changed in-progress key", e)
	}
	final, e := st.ListCertificateCaptureSecrets(ctx)
	if e != nil || len(final) != 4 {
		t.Fatal(e)
	}
	for _, r := range final {
		aad := secret.CertificateCapturePasswordAAD(r.Binding.DeviceID, r.Binding.InstanceID, r.OperationID)
		plain, e := newBox.Open(r.Sealed, aad)
		if e != nil || string(plain) != passwords[r.OperationID] {
			t.Fatal("password changed or binding lost", e)
		}
		if _, e = oldBox.Open(r.Sealed, aad); e == nil {
			t.Fatal("old key still opens rotated secret")
		}
		c, e := st.GetCertificateCapture(ctx, r.OperationID)
		if e != nil || c.State != states[r.OperationID] || c.Metadata.Binding != binding || c.CurrentDeviceID != nil {
			t.Fatal("rotation changed immutable capture state", e)
		}
		if strings.Contains(logs.String(), passwords[r.OperationID]) {
			t.Fatal("rotation logged plaintext password")
		}
	}
	reader, e := blob.OpenReadOnly(blobDir, newBox)
	if e != nil {
		t.Fatal(e)
	}
	var reopened bytes.Buffer
	if e = reader.Get(rows[3].OperationID, &reopened); e != nil || !bytes.Equal(reopened.Bytes(), blobBytes) {
		t.Fatal("old certificate artifact became unreadable", e)
	}
	if _, e = os.Stat(keyPath + ".rotating"); !os.IsNotExist(e) {
		t.Fatal("rotation marker retained after success", e)
	}
}
