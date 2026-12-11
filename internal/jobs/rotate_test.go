package jobs

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

// rotateFixture seeds one of each kind of secret RotateMasterKey needs to
// re-encrypt, under a real on-disk master key, and records the plaintext
// values so a test can verify they still decrypt correctly afterward.
type rotateFixture struct {
	st            *sqlite.Store
	masterKeyPath string
	blobDir       string
	oldBox        *secret.Box

	credID     int64
	credPlain  []byte
	devID      int64
	backupID   int64
	backupPass string
	peerID     int64
	peerName   string
	peerPriv   []byte
	blobID     string
	blobPlain  []byte
}

func newRotateFixture(t *testing.T) *rotateFixture {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()

	masterKeyPath := filepath.Join(dir, "master.key")
	box, err := secret.LoadOrCreate(masterKeyPath)
	if err != nil {
		t.Fatal(err)
	}

	st, err := sqlite.OpenForRotation(context.Background(), filepath.Join(dir, "gonetik.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	f := &rotateFixture{st: st, masterKeyPath: masterKeyPath, blobDir: filepath.Join(dir, "blobs"), oldBox: box}

	// Credential.
	f.credPlain = []byte(`{"password":"s3cret"}`)
	credID, err := st.CreateCredential(ctx, "lab", "admin", []byte{})
	if err != nil {
		t.Fatal(err)
	}
	f.credID = credID
	sealed, err := box.Seal(f.credPlain, secret.CredentialAAD(credID))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetCredentialCipher(ctx, credID, sealed); err != nil {
		t.Fatal(err)
	}

	// Device (needed as a FK target for the binary backup and WG profile).
	devID, err := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "10.0.0.1", CredentialID: credID})
	if err != nil {
		t.Fatal(err)
	}
	f.devID = devID

	// Binary backup with a sealed (current-scheme) password.
	f.backupPass = "a-random-backup-password"
	backupID, err := st.InsertBinaryBackup(ctx, domain.BinaryBackup{
		DeviceID: devID, OSVersion: "7.23.1", BlobID: "blob1", SHA256: "deadbeef", SizeBytes: 123, Reason: "manual",
	}, backupPasswordSealedRef, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.backupID = backupID
	sealed, err = box.Seal([]byte(f.backupPass), secret.BinaryBackupPasswordAAD(backupID))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetBinaryBackupPassword(ctx, backupID, sealed); err != nil {
		t.Fatal(err)
	}

	// Retained WireGuard peer key.
	profileID, err := st.UpsertWGProfile(ctx, devID, "wg0", 51820, "server-pub-key", "10.10.0.1/24", "vpn.example.com:51820")
	if err != nil {
		t.Fatal(err)
	}
	f.peerName = "laptop"
	f.peerPriv = []byte("client-private-key-bytes")
	sealed, err = box.Seal(f.peerPriv, secret.WGPeerKeyAAD(clientCommentPrefix+f.peerName))
	if err != nil {
		t.Fatal(err)
	}
	peerID, err := st.InsertWGPeer(ctx, domain.WGPeer{
		ProfileID: profileID, Name: f.peerName, PublicKey: "client-pub-key",
		AllowedIPs: "10.10.0.2/32", ClientAddress: "10.10.0.2/32",
	}, sealed)
	if err != nil {
		t.Fatal(err)
	}
	f.peerID = peerID

	// Blob store content (a binary router backup).
	blobStore, err := blob.New(f.blobDir, box)
	if err != nil {
		t.Fatal(err)
	}
	blobID, err := blob.NewID()
	if err != nil {
		t.Fatal(err)
	}
	f.blobID = blobID
	f.blobPlain = bytes.Repeat([]byte("router-backup-bytes"), 100)
	if _, err := blobStore.Put(blobID, bytes.NewReader(f.blobPlain)); err != nil {
		t.Fatal(err)
	}

	return f
}

// verify confirms every seeded secret still decrypts to its original
// plaintext, using whatever the CURRENT master key on disk is.
func (f *rotateFixture) verify(t *testing.T) {
	t.Helper()
	ctx := context.Background()

	keyBytes, err := os.ReadFile(f.masterKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	box, err := secret.New(keyBytes)
	if err != nil {
		t.Fatal(err)
	}

	_, _, sealed, err := f.st.CredentialCipher(ctx, f.credID)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := box.Open(sealed, secret.CredentialAAD(f.credID))
	if err != nil {
		t.Fatalf("credential does not decrypt under the current key: %v", err)
	}
	if !bytes.Equal(plain, f.credPlain) {
		t.Fatalf("credential plaintext changed: got %q, want %q", plain, f.credPlain)
	}

	_, _, passwordSealed, err := f.st.GetBinaryBackup(ctx, f.backupID)
	if err != nil {
		t.Fatal(err)
	}
	passPlain, err := box.Open(passwordSealed, secret.BinaryBackupPasswordAAD(f.backupID))
	if err != nil {
		t.Fatalf("binary backup password does not decrypt under the current key: %v", err)
	}
	if string(passPlain) != f.backupPass {
		t.Fatalf("binary backup password changed: got %q, want %q", passPlain, f.backupPass)
	}

	peers, err := f.st.ListWGPeerSealedKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var peerSealed []byte
	for _, p := range peers {
		if p.ID == f.peerID {
			peerSealed = p.Sealed
		}
	}
	if peerSealed == nil {
		t.Fatal("WG peer sealed key not found")
	}
	privPlain, err := box.Open(peerSealed, secret.WGPeerKeyAAD(clientCommentPrefix+f.peerName))
	if err != nil {
		t.Fatalf("WG peer key does not decrypt under the current key: %v", err)
	}
	if !bytes.Equal(privPlain, f.peerPriv) {
		t.Fatalf("WG peer key changed: got %q, want %q", privPlain, f.peerPriv)
	}

	blobStore, err := blob.New(f.blobDir, box)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := blobStore.Get(f.blobID, &buf); err != nil {
		t.Fatalf("blob does not decrypt under the current key: %v", err)
	}
	if !bytes.Equal(buf.Bytes(), f.blobPlain) {
		t.Fatal("blob plaintext changed")
	}
}

func TestRotateMasterKeyReencryptsEverything(t *testing.T) {
	f := newRotateFixture(t)
	f.verify(t) // sanity: the fixture itself is internally consistent

	oldKeyBytes, err := os.ReadFile(f.masterKeyPath)
	if err != nil {
		t.Fatal(err)
	}

	if err := RotateMasterKey(context.Background(), f.st, f.blobDir, f.masterKeyPath, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}

	newKeyBytes, err := os.ReadFile(f.masterKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(oldKeyBytes, newKeyBytes) {
		t.Fatal("master key file was not actually changed")
	}

	f.verify(t) // everything still decrypts, now under the NEW key

	// The credential is now sealed under the new key; the OLD box must no
	// longer be able to open it.
	_, _, sealedNow, err := f.st.CredentialCipher(context.Background(), f.credID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.oldBox.Open(sealedNow, secret.CredentialAAD(f.credID)); err == nil {
		t.Fatal("the old master key should no longer decrypt the (now re-sealed) credential")
	}

	if _, err := os.Stat(f.masterKeyPath + ".rotating"); !os.IsNotExist(err) {
		t.Fatalf("in-progress rotation marker should be removed after success, stat err = %v", err)
	}
}

// TestRotateMasterKeyMigratesLegacyAADCredential: a credential still sealed
// under the original name-bound AAD (never re-dialed since the scheme moved
// to row ids) must be landed on the id-bound AAD by rotation, not error out.
func TestRotateMasterKeyMigratesLegacyAADCredential(t *testing.T) {
	f := newRotateFixture(t)
	ctx := context.Background()

	// Re-seal the fixture credential the way the pre-fork build did: bound to
	// its name.
	legacySealed, err := f.oldBox.Seal(f.credPlain, secret.LegacyCredentialAAD("lab"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.SetCredentialCipher(ctx, f.credID, legacySealed); err != nil {
		t.Fatal(err)
	}

	if err := RotateMasterKey(ctx, f.st, f.blobDir, f.masterKeyPath, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	// verify() opens with the CURRENT (id-bound) AAD under the new key — the
	// legacy row must have been migrated, not just carried over.
	f.verify(t)
}

// TestRotateMasterKeyMigratesDerivedBackupPasswords is a regression test: a
// binary backup taken before the password_sealed column derives its password
// from the master key on demand, so the password exists nowhere but in that
// key. Rotation used to skip these rows entirely — after which the derivation
// silently returned a *different* password than the one RouterOS encrypted the
// file with, and the backup was unrestorable forever, with the break surfacing
// only mid-restore. Rotation is the last moment the old key exists, so it must
// migrate them into the sealed scheme.
func TestRotateMasterKeyMigratesDerivedBackupPasswords(t *testing.T) {
	f := newRotateFixture(t)
	ctx := context.Background()

	// Two pre-column backups: one on the per-device derivation (v2), one on
	// the original fleet-wide one (v1). Their passwords are what RouterOS
	// used, so they are what a restore must still produce afterwards.
	perDevice, err := f.st.InsertBinaryBackup(ctx, domain.BinaryBackup{
		DeviceID: f.devID, OSVersion: "7.23.1", BlobID: "legacy-blob-1", SHA256: "aa", SizeBytes: 1, Reason: "manual",
	}, backupPasswordRefFor(f.devID), nil)
	if err != nil {
		t.Fatal(err)
	}
	fleetWide, err := f.st.InsertBinaryBackup(ctx, domain.BinaryBackup{
		DeviceID: f.devID, OSVersion: "7.23.1", BlobID: "legacy-blob-2", SHA256: "bb", SizeBytes: 2, Reason: "manual",
	}, legacyBackupPasswordRef, nil)
	if err != nil {
		t.Fatal(err)
	}
	wantPerDevice, err := f.oldBox.DeriveHex(backupPasswordLabelFor(f.devID), 24)
	if err != nil {
		t.Fatal(err)
	}
	wantFleetWide, err := f.oldBox.DeriveHex(legacyBackupPasswordLabel, 24)
	if err != nil {
		t.Fatal(err)
	}

	if err := RotateMasterKey(ctx, f.st, f.blobDir, f.masterKeyPath, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}

	// Resolve each backup's password the way a restore does, under the NEW key.
	newBox, err := secret.LoadOrCreate(f.masterKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	e := &Engine{Box: newBox, Logger: slog.New(slog.DiscardHandler)}
	for _, tc := range []struct {
		name string
		id   int64
		want string
	}{
		{"per-device derivation", perDevice, wantPerDevice},
		{"fleet-wide derivation", fleetWide, wantFleetWide},
	} {
		_, ref, sealed, err := f.st.GetBinaryBackup(ctx, tc.id)
		if err != nil {
			t.Fatal(err)
		}
		if sealed == nil {
			t.Fatalf("%s: rotation left the backup on the derive-on-demand scheme; its password is now unrecoverable", tc.name)
		}
		got, err := e.resolveBinaryBackupPassword(tc.id, f.devID, ref, sealed)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got != tc.want {
			t.Fatalf("%s: restore would use %q, but RouterOS encrypted the file with %q", tc.name, got, tc.want)
		}
	}
}

// TestRotateMasterKeyRefusesCorruptRotatingKey: a wrong-size in-progress key
// file can't be a torn write (the write is atomic) — regenerating a new key
// over it would orphan rows already re-sealed, so rotation must refuse.
func TestRotateMasterKeyRefusesCorruptRotatingKey(t *testing.T) {
	f := newRotateFixture(t)
	if err := os.WriteFile(f.masterKeyPath+".rotating", []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := RotateMasterKey(context.Background(), f.st, f.blobDir, f.masterKeyPath, slog.New(slog.DiscardHandler))
	if err == nil || !strings.Contains(err.Error(), "corrupt") {
		t.Fatalf("expected a corrupt-key refusal, got %v", err)
	}
	f.verify(t) // nothing was touched
}

// TestRotateMasterKeyResumesAfterInterruption is a regression test for the
// crash-safety design: if RotateMasterKey is interrupted after the new key
// was persisted (masterKeyPath+".rotating") but before every secret was
// re-sealed, re-running it must pick the SAME new key back up — not
// generate a different one, which would orphan whatever was already
// migrated — and tolerate rows that are already under the new key.
func TestRotateMasterKeyResumesAfterInterruption(t *testing.T) {
	f := newRotateFixture(t)
	ctx := context.Background()

	// Simulate a rotation that got partway through: the new key already
	// exists on disk, and the credential (only) has already been re-sealed
	// under it, but the master key file itself hasn't been swapped yet, and
	// nothing else (binary backup password, WG peer key, blob) has moved.
	newKeyBytes := make([]byte, 32)
	copy(newKeyBytes, bytes.Repeat([]byte{0x42}, 32))
	if err := os.WriteFile(f.masterKeyPath+".rotating", newKeyBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	newBox, err := secret.New(newKeyBytes)
	if err != nil {
		t.Fatal(err)
	}
	resealed, err := newBox.Seal(f.credPlain, secret.CredentialAAD(f.credID))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.SetCredentialCipher(ctx, f.credID, resealed); err != nil {
		t.Fatal(err)
	}

	if err := RotateMasterKey(ctx, f.st, f.blobDir, f.masterKeyPath, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}

	gotKey, err := os.ReadFile(f.masterKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotKey, newKeyBytes) {
		t.Fatal("resumed rotation activated a different key than the one already in progress")
	}
	f.verify(t)
}

func TestRotateMasterKeyCorruptBlobKeepsKeysAndResumes(t *testing.T) {
	f := newRotateFixture(t)
	ctx := context.Background()
	oldKey, err := os.ReadFile(f.masterKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	newKey := bytes.Repeat([]byte{0x75}, 32)
	if err := os.WriteFile(f.masterKeyPath+".rotating", newKey, 0600); err != nil {
		t.Fatal(err)
	}
	newBox, err := secret.New(newKey)
	if err != nil {
		t.Fatal(err)
	}
	bs, err := blob.NewOwned(f.blobDir, newBox, f.st.BlobWork)
	if err != nil {
		t.Fatal(err)
	}
	// The directory now contains both current-key and already-migrated ciphertext.
	id := "ffffffffffffffffffffffffffffffff"
	if _, err := bs.Put(id, strings.NewReader("already migrated")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(f.blobDir, f.blobID[:2], f.blobID+".age")
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	corrupt := append([]byte(nil), original...)
	corrupt[len(corrupt)-1] ^= 1
	if err := os.WriteFile(path, corrupt, 0600); err != nil {
		t.Fatal(err)
	}
	if err := RotateMasterKey(ctx, f.st, f.blobDir, f.masterKeyPath, slog.New(slog.DiscardHandler)); err == nil {
		t.Fatal("corruption accepted")
	}
	for path, want := range map[string][]byte{f.masterKeyPath: oldKey, f.masterKeyPath + ".rotating": newKey} {
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatal("key lost or activated prematurely", err)
		}
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, corrupt) {
		t.Fatal("corrupt source overwritten", err)
	}
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	if err := RotateMasterKey(ctx, f.st, f.blobDir, f.masterKeyPath, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal("resume", err)
	}
	f.verify(t)
	var out bytes.Buffer
	if err := bs.Get(id, &out); err != nil || out.String() != "already migrated" {
		t.Fatal("mixed-key blob lost", err)
	}
}
