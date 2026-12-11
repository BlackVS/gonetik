package recoveryexport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/BlackVS/gonetik/internal/storageformat"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

func transferCustodySeed(t *testing.T) (fixture, string) {
	t.Helper()
	f := seed(t)
	id := strings.Repeat("d", 32)
	target := "/opt/recovered"
	identity, err := age.GenerateX25519Identity()
	require(t, err)
	var cipher bytes.Buffer
	w, err := age.Encrypt(&cipher, identity.Recipient())
	require(t, err)
	_, err = w.Write([]byte("synthetic retained archive"))
	require(t, err)
	require(t, w.Close())
	dir := filepath.Join(f.dir+"-external-copies", id)
	require(t, os.MkdirAll(dir, 0700))
	archive := filepath.Join(dir, "archive.tar.age")
	require(t, os.WriteFile(archive, cipher.Bytes(), 0600))
	// The sibling remains under this test's private parent and is removed by
	// TempDir's normal cleanup. No external destination is contacted.
	destination := storageformat.Destination{Endpoint: "https://storage.example", Region: "local", Bucket: "backups"}
	hash := sha256.Sum256(cipher.Bytes())
	digest := hex.EncodeToString(hash[:])
	journal, err := sql.Open("sqlite", filepath.Join(dir, "transfer.sqlite"))
	require(t, err)
	record := storageformat.Record{Destination: destination, Key: "gonetik/copies/" + strings.Repeat("e", 32) + ".tar.age", SHA256: digest, Bytes: int64(cipher.Len()), MinimumDays: 7}
	encoded, err := json.Marshal(record)
	require(t, err)
	_, err = journal.Exec("PRAGMA application_id=1196311379; CREATE TABLE s3_copy (id INTEGER PRIMARY KEY CHECK(id=1), record BLOB NOT NULL)")
	require(t, err)
	_, err = journal.Exec("INSERT INTO s3_copy(id,record) VALUES(1,?)", encoded)
	require(t, err)
	require(t, journal.Close())
	intent := sqlite.ExternalCopyIntent{Destination: destination, Recipient: identity.Recipient().String(), Kinds: []string{"plain"}, MinimumDays: 7, Format: 1, Device: sqlite.CopyDeviceIdentity{ID: 1, InstanceID: strings.Repeat("a", 32)}}
	intent.Limits, err = json.Marshal(DefaultCaptureLimits())
	require(t, err)
	body, err := json.Marshal(intent)
	require(t, err)
	receipt, err := json.Marshal(offlineCaptureReceipt{Output: target + "/data-external-copies/" + id + "/archive.tar.age", Devices: 1, Artifacts: 1, CiphertextBytes: int64(cipher.Len()), SHA256: digest, Selection: []ArtifactReceipt{{DeviceID: 1, ArtifactID: 1, Kind: Plain, TakenAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}}})
	require(t, err)
	mutate(t, f.dir, `INSERT INTO external_copies(run_id,device_id,definition_id,destination_id,operation_id,intent,phase,remote_started,reservation,capture_receipt) VALUES(1,1,0,1,?,?,'transferring',1,268435456,?)`, id, string(body), string(receipt))
	return f, target
}

func TestTransferCustodyOfflineReplay(t *testing.T) {
	f, target := transferCustodySeed(t)
	before := hashes(t, filepath.Dir(f.dir))
	r := open(t, f, DefaultLimits())
	got, err := r.VerifyTransferCustody(t.Context(), target, 100, 16<<20)
	require(t, err)
	if got.Operations != 1 || got.OpenOperations != 1 || got.Journals != 1 || got.VerifiedLocalArchives != 1 || got.UncertainRemoteOutcomes != 1 || got.Reservations != 268435456 {
		t.Fatal(got)
	}
	again, err := r.VerifyTransferCustody(t.Context(), target, 100, 16<<20)
	require(t, err)
	if again != got {
		t.Fatal("replay differs")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	cancelled, err := r.VerifyTransferCustody(ctx, target, 100, 16<<20)
	if !errors.Is(err, context.Canceled) || cancelled != (TransferCustodyReport{}) {
		t.Fatal("cancelled transfer validation returned a report", err)
	}
	require(t, r.Close())
	if !reflect.DeepEqual(before, hashes(t, filepath.Dir(f.dir))) {
		t.Fatal("source changed")
	}
}

func TestTransferCustodySavedTrailingSlash(t *testing.T) {
	f, target := transferCustodySeed(t)
	mutate(t, f.dir, `UPDATE external_copies SET intent=json_set(intent,'$.destination.endpoint','https://storage.example/')`)
	before := hashes(t, filepath.Dir(f.dir))
	r := open(t, f, DefaultLimits())
	got, err := r.VerifyTransferCustody(t.Context(), target, 100, 16<<20)
	require(t, err)
	if got.Journals != 1 {
		t.Fatal(got)
	}
	require(t, r.Close())
	if !reflect.DeepEqual(before, hashes(t, filepath.Dir(f.dir))) {
		t.Fatal("normalization changed retained evidence")
	}
}

func TestTransferCustodyRejectsCorruption(t *testing.T) {
	for _, which := range []string{"hash", "journal", "destination", "missing", "budget"} {
		t.Run(which, func(t *testing.T) {
			f, target := transferCustodySeed(t)
			dir := filepath.Join(f.dir+"-external-copies", strings.Repeat("d", 32))
			limit := int64(16 << 20)
			switch which {
			case "hash":
				require(t, os.WriteFile(filepath.Join(dir, "archive.tar.age"), []byte("bad"), 0600))
			case "journal":
				require(t, os.WriteFile(filepath.Join(dir, "transfer.sqlite"), []byte("bad"), 0600))
			case "destination":
				mutate(t, f.dir, `UPDATE external_copies SET intent=json_set(intent,'$.destination.bucket','other')`)
			case "missing":
				require(t, os.Remove(filepath.Join(dir, "transfer.sqlite")))
			case "budget":
				limit = 1
			}
			r := open(t, f, DefaultLimits())
			got, err := r.VerifyTransferCustody(t.Context(), target, 100, limit)
			if err == nil || got != (TransferCustodyReport{}) {
				t.Fatal("corruption accepted")
			}
		})
	}
}
