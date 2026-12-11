package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"testing"
)

// The gosec2fa migration must not orphan a single sealed row. These tests
// pin the two byte-level contracts the shim relies on: the AAD strings are
// exactly what the pre-migration implementation produced, and a value
// sealed by the OLD code (raw AES-256-GCM, nonce||ct) opens through the
// module's Box.

func TestAADFormatsUnchanged(t *testing.T) {
	cases := []struct {
		got  []byte
		want string
	}{
		{CredentialAAD(42), "credential:42"},
		{LegacyCredentialAAD("edge-router"), "credential:edge-router"},
		{BinaryBackupPasswordAAD(7), "binbackup-password:7"},
		{WGPeerKeyAAD("laptop@wg0"), "wgpeer:laptop@wg0"},
		{UserTOTPAAD(3), "user-totp:3"},
	}
	for _, c := range cases {
		if string(c.got) != c.want {
			t.Errorf("AAD = %q, want %q — existing sealed rows would be orphaned", c.got, c.want)
		}
	}
}

// oldSeal is the pre-migration Seal, verbatim: AES-256-GCM, random nonce,
// output nonce||ciphertext with the AAD in the tag.
func oldSeal(t *testing.T, key, plaintext, aad []byte) []byte {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	return aead.Seal(nonce, nonce, plaintext, aad)
}

// DeriveHex is the one on-disk byte contract whose implementation actually
// changed in the migration (x/crypto/hkdf → stdlib crypto/hkdf), and its
// output is what RouterOS used to AES-encrypt existing binary backups. A
// fixed vector — not a value derived through the function under test —
// makes any future drift fail CI instead of surfacing during an emergency
// restore.
func TestDeriveHexVector(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	box, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := box.DeriveHex("binbackup-password:42", 16)
	if err != nil {
		t.Fatal(err)
	}
	const want = "ceaf3e5b5a8120296a8149840bafcc14" // pinned pre-merge, HKDF-SHA256
	if got != want {
		t.Fatalf("DeriveHex vector drifted: %s, want %s — existing binary backups would become unrestorable", got, want)
	}
}

func TestOldSealedValuesStillOpen(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	sealed := oldSeal(t, key, []byte("router-password"), CredentialAAD(42))

	box, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := box.Open(sealed, CredentialAAD(42))
	if err != nil {
		t.Fatalf("pre-migration ciphertext does not open through the module: %v", err)
	}
	if string(pt) != "router-password" {
		t.Fatalf("round trip = %q", pt)
	}
	// And the binding still holds: another row's AAD must not open it.
	if _, err := box.Open(sealed, CredentialAAD(43)); err == nil {
		t.Fatal("ciphertext opened under another row's AAD")
	}
}
