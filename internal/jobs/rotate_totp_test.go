package jobs

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

// TestRotateMasterKeyResealsTOTPSeeds: a user's second factor must survive a
// master-key rotation — otherwise rotation locks every 2FA user out.
func TestRotateMasterKeyResealsTOTPSeeds(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	masterKeyPath := filepath.Join(dir, "master.key")
	blobDir := filepath.Join(dir, "blobs")
	if err := os.MkdirAll(blobDir, 0o700); err != nil {
		t.Fatal(err)
	}
	st, err := sqlite.OpenForRotation(ctx, filepath.Join(dir, "gonetik.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	oldBox, err := secret.LoadOrCreate(masterKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	userID, err := st.CreateUser(ctx, "alice", "$argon2id$fake", "admin")
	if err != nil {
		t.Fatal(err)
	}
	seed := []byte("12345678901234567890")
	sealed, err := oldBox.Seal(seed, secret.UserTOTPAAD(userID))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetUserTOTP(ctx, userID, sealed); err != nil {
		t.Fatal(err)
	}
	if err := st.ConfirmUserTOTP(ctx, userID); err != nil {
		t.Fatal(err)
	}

	if err := RotateMasterKey(ctx, st, blobDir, masterKeyPath, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}

	newBox, err := secret.LoadOrCreate(masterKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	nowSealed, confirmed, _, err := st.UserTOTP(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	if !confirmed {
		t.Fatal("rotation cleared the confirmed flag")
	}
	plain, err := newBox.Open(nowSealed, secret.UserTOTPAAD(userID))
	if err != nil {
		t.Fatalf("TOTP seed does not decrypt under the rotated key: %v", err)
	}
	if !bytes.Equal(plain, seed) {
		t.Fatal("TOTP seed changed across rotation")
	}
	if _, err := oldBox.Open(nowSealed, secret.UserTOTPAAD(userID)); err == nil {
		t.Fatal("the old key still opens the re-sealed TOTP seed")
	}
}
