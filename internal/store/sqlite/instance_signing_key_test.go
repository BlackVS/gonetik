package sqlite

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"path/filepath"
	"sync"
	"testing"

	"github.com/BlackVS/gonetik/internal/secret"
)

func TestInstanceSigningKeyConcurrentInitialization(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "gonetik.db")
	first, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	box, err := secret.New(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = first.InstanceSigningKey(ctx, box); !errors.Is(err, ErrInstanceSigningKeyMissing) {
		t.Fatalf("missing identity: %v", err)
	}
	keys := make([]ed25519.PrivateKey, 12)
	errs := make([]error, len(keys))
	var wg sync.WaitGroup
	stores := []*Store{first, second}
	for i := range keys {
		wg.Add(1)
		go func() {
			defer wg.Done()
			keys[i], errs[i] = stores[i%2].InitializeInstanceSigningKey(ctx, box)
		}()
	}
	wg.Wait()
	for i, key := range keys {
		if errs[i] != nil {
			t.Fatal(errs[i])
		}
		if !bytes.Equal(keys[0], key) {
			t.Fatal("concurrent initialization changed identity")
		}
	}
	var count int
	var detail string
	if err = first.db.QueryRow(`SELECT COUNT(*),detail FROM audit_log WHERE action='instance.signing_key_initialized'`).Scan(&count, &detail); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("creation audit count %d", count)
	}
	var publicAudit map[string]string
	if err = json.Unmarshal([]byte(detail), &publicAudit); err != nil {
		t.Fatal(err)
	}
	if len(publicAudit) != 1 || publicAudit["public_key"] != base64.StdEncoding.EncodeToString(keys[0].Public().(ed25519.PublicKey)) {
		t.Fatal("audit contains unexpected identity information")
	}
	if err = first.RotateInstanceSigningKey(ctx, box, box); err == nil {
		t.Fatal("rotation allowed without exclusive state ownership")
	}
	var sealed []byte
	if err = first.db.QueryRow(`SELECT sealed_seed FROM instance_signing_key`).Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, keys[0].Seed()) || bytes.Contains([]byte(detail), keys[0].Seed()) {
		t.Fatal("seed exposed")
	}
	message := []byte("fixture manifest")
	if !ed25519.Verify(keys[0].Public().(ed25519.PublicKey), message, ed25519.Sign(keys[1], message)) {
		t.Fatal("persisted identity cannot sign")
	}
	wrong, _ := secret.New(bytes.Repeat([]byte{8}, 32))
	if _, err = second.InitializeInstanceSigningKey(ctx, wrong); err == nil {
		t.Fatal("wrong master key accepted")
	}
	key, err := first.InstanceSigningKey(ctx, box)
	if err != nil || !bytes.Equal(key, keys[0]) {
		t.Fatal("failed initialization replaced identity")
	}
}

func TestInstanceSigningKeyRefusesCorruptionAndAuditFailure(t *testing.T) {
	ctx := context.Background()
	st, err := OpenForRotation(ctx, filepath.Join(t.TempDir(), "gonetik.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	box, _ := secret.New(bytes.Repeat([]byte{1}, 32))
	newBox, _ := secret.New(bytes.Repeat([]byte{2}, 32))
	if _, err = st.db.Exec(`CREATE TRIGGER fail_signer_audit BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT,'fixture failure'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err = st.InitializeInstanceSigningKey(ctx, box); err == nil {
		t.Fatal("audit failure accepted")
	}
	if _, err = st.InstanceSigningKey(ctx, box); !errors.Is(err, ErrInstanceSigningKeyMissing) {
		t.Fatalf("identity survived failed transaction: %v", err)
	}
	if _, err = st.db.Exec(`DROP TRIGGER fail_signer_audit`); err != nil {
		t.Fatal(err)
	}
	if _, err = st.InitializeInstanceSigningKey(ctx, box); err != nil {
		t.Fatal(err)
	}
	short, _ := box.Seal([]byte("short"), secret.InstanceSigningKeyAAD())
	for _, corrupt := range [][]byte{[]byte("invalid ciphertext"), short} {
		if _, err = st.db.Exec(`UPDATE instance_signing_key SET sealed_seed=?`, corrupt); err != nil {
			t.Fatal(err)
		}
		if _, err = st.InstanceSigningKey(ctx, box); err == nil {
			t.Fatal("corrupt seed accepted")
		}
		if _, err = st.InitializeInstanceSigningKey(ctx, box); err == nil {
			t.Fatal("corrupt identity overwritten")
		}
		if err = st.RotateInstanceSigningKey(ctx, box, newBox); err == nil {
			t.Fatal("rotation accepted corrupt signing identity")
		}
		var after []byte
		if err = st.db.QueryRow(`SELECT sealed_seed FROM instance_signing_key`).Scan(&after); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(after, corrupt) {
			t.Fatal("corruption evidence replaced")
		}
	}
}
