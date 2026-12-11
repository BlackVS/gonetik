package jobs

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"os"

	"github.com/BlackVS/gonetik/deps/gosec2fa/secretbox"

	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

// RotateMasterKey generates a new master key and re-encrypts every secret
// that depends on the old one: credentials, binary-backup and certificate-capture passwords,
// retained WireGuard peer private keys, and the blob store's contents
// (binary router backups). Config snapshots are untouched — they're stored
// compressed but not encrypted.
//
// It is crash-safe and resumable: the new key is written to disk (as
// masterKeyPath+".rotating") before anything is re-sealed, so the new key
// material is never only-in-memory; if the process dies partway through,
// re-running RotateMasterKey picks the same in-progress key back up (rather
// than generating yet another one, which would orphan whatever was already
// migrated) and each re-seal step tolerates a row that's already been
// migrated to the new key in a previous attempt. masterKeyPath itself is
// only overwritten — atomically — as the very last step, once every secret
// has been confirmed re-sealed.
func RotateMasterKey(ctx context.Context, st *sqlite.Store, blobDir, masterKeyPath string, logger *slog.Logger) error {
	if err := st.RequireRotationOwnership(); err != nil {
		return err
	}
	oldKeyBytes, err := os.ReadFile(masterKeyPath)
	if err != nil {
		return fmt.Errorf("read current master key: %w", err)
	}
	oldBox, err := secret.New(oldKeyBytes)
	if err != nil {
		return fmt.Errorf("load current master key: %w", err)
	}

	rotatingPath := masterKeyPath + ".rotating"
	newKeyBytes, err := loadOrCreateRotatingKey(rotatingPath)
	if err != nil {
		return err
	}
	newBox, err := secret.New(newKeyBytes)
	if err != nil {
		return fmt.Errorf("build new master key: %w", err)
	}
	if err := st.ReconcileRecoveryBeforeRotation(ctx, oldBox); err != nil {
		return err
	}
	if err := st.CheckRecoveryRotationFiles(ctx, oldBox); err != nil {
		return err
	}

	if err := rotateCredentials(ctx, st, oldBox, newBox, logger); err != nil {
		return err
	}
	if err := rotateBinaryBackupPasswords(ctx, st, oldBox, newBox, logger); err != nil {
		return err
	}
	if err := rotateCertificateCapturePasswords(ctx, st, oldBox, newBox, logger); err != nil {
		return err
	}
	if err := rotateWGPeerKeys(ctx, st, oldBox, newBox, logger); err != nil {
		return err
	}
	if err := rotateUserTOTPSeeds(ctx, st, oldBox, newBox, logger); err != nil {
		return err
	}
	if err := rotateNotificationSettings(ctx, st, oldBox, newBox); err != nil {
		return err
	}
	if err := rotateS3Destinations(ctx, st, oldBox, newBox); err != nil {
		return err
	}
	if err := st.RotateInstanceSigningKey(ctx, oldBox, newBox); err != nil {
		return err
	}
	if err := st.RotateRecoverySecrets(ctx, oldBox, newBox); err != nil {
		return err
	}
	if err := rotateBlobStore(ctx, st, blobDir, oldBox, newBox, logger); err != nil {
		return err
	}
	if err := rotateBlobStore(ctx, st, st.RecoveryBlobDir(), oldBox, newBox, logger); err != nil {
		return err
	}
	if err := st.VerifyRecoveryAfterRotation(ctx, newBox); err != nil {
		return err
	}

	if err := replaceKeyFile(masterKeyPath, newKeyBytes); err != nil {
		return fmt.Errorf("activate new master key (all secrets were re-sealed, but the key file itself could not be swapped — re-run to retry just this step): %w", err)
	}
	if err := os.Remove(rotatingPath); err != nil && !os.IsNotExist(err) {
		logger.Warn("rotation complete, but could not remove the in-progress key file", "path", rotatingPath, "error", err)
	}
	logger.Info("master key rotated")
	return nil
}

// loadOrCreateRotatingKey returns the in-progress new key, generating and
// persisting one if this is a fresh rotation (not a resume). The key is
// written atomically and synced BEFORE any re-seal runs: rows migrated to a
// key that only ever lived in memory (or in a torn file) would be openable
// under no key at all.
func loadOrCreateRotatingKey(rotatingPath string) ([]byte, error) {
	existing, err := os.ReadFile(rotatingPath)
	switch {
	case err == nil && len(existing) == 32:
		return existing, nil
	case err == nil:
		// The write below is atomic, so a wrong-size file can't be a torn
		// write from a crashed attempt — it's real corruption. Silently
		// regenerating would orphan every row already re-sealed under the
		// key this file used to hold; the operator has to decide.
		return nil, fmt.Errorf("in-progress key %s is corrupt (%d bytes, want 32); if no previous rotation attempt got far enough to re-seal anything, delete it and re-run", rotatingPath, len(existing))
	case !os.IsNotExist(err):
		return nil, fmt.Errorf("read in-progress new master key: %w", err)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(rotatingPath, key); err != nil {
		return nil, fmt.Errorf("write in-progress new master key: %w", err)
	}
	return key, nil
}

// replaceKeyFile atomically overwrites masterKeyPath with newKey.
func replaceKeyFile(masterKeyPath string, newKey []byte) error {
	return writeFileAtomic(masterKeyPath, newKey)
}

// writeFileAtomic writes data to path via a synced temp file in the same
// directory (so the rename stays on one filesystem) renamed over the target —
// after it returns, the file is either the complete new content, durably, or
// untouched. Key material must never exist as a torn file.
func writeFileAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// reseal migrates one row via the module's resumable-rotation contract
// (secretbox.Reseal tolerates rows a previous, interrupted attempt already
// migrated by returning them unchanged), translated back to the
// alreadyDone shape the rotate* callers branch on. Failing under both keys
// is a real error.
func reseal(oldBox, newBox *secret.Box, sealed, aad []byte) (newSealed []byte, alreadyDone bool, err error) {
	out, rerr := secretbox.Reseal(oldBox, newBox, sealed, aad)
	if rerr != nil {
		return nil, false, fmt.Errorf("could not open under the current or in-progress new key")
	}
	if bytes.Equal(out, sealed) {
		return nil, true, nil
	}
	return out, false, nil
}

func rotateCredentials(ctx context.Context, st *sqlite.Store, oldBox, newBox *secret.Box, logger *slog.Logger) error {
	rows, err := st.ListCredentialCiphers(ctx)
	if err != nil {
		return fmt.Errorf("list credentials: %w", err)
	}
	for _, c := range rows {
		ns, done, err := reseal(oldBox, newBox, c.Sealed, secret.CredentialAAD(c.ID))
		if err != nil {
			// A row still sealed under the legacy name-bound AAD (never
			// re-dialed since the scheme changed): open it under that binding
			// and land it on the id-bound AAD in the same step.
			plain, lerr := oldBox.Open(c.Sealed, secret.LegacyCredentialAAD(c.Name))
			if lerr != nil {
				return fmt.Errorf("credential %d: %w", c.ID, err)
			}
			if ns, err = newBox.Seal(plain, secret.CredentialAAD(c.ID)); err != nil {
				return fmt.Errorf("credential %d: re-seal legacy row: %w", c.ID, err)
			}
			done = false
		}
		if done {
			continue
		}
		if err := st.SetCredentialCipher(ctx, c.ID, ns); err != nil {
			return fmt.Errorf("credential %d: store re-sealed secret: %w", c.ID, err)
		}
	}
	logger.Info("rotated credentials", "count", len(rows))
	return nil
}

func rotateBinaryBackupPasswords(ctx context.Context, st *sqlite.Store, oldBox, newBox *secret.Box, logger *slog.Logger) error {
	// Migrate the deprecated derive-on-demand backups FIRST, while the old key
	// is still here. Their password is not stored anywhere — it is re-derived
	// from the master key on demand — so a rotation that ignored them left the
	// derivation quietly producing a *different* password than the one RouterOS
	// used to encrypt the file, and the backup became unrestorable with no
	// error until someone actually needed it. Deriving under the old key and
	// sealing under the new one converts them to the current scheme, and the
	// only moment that is possible is right here.
	if err := migrateDerivedBackupPasswords(ctx, st, oldBox, newBox, logger); err != nil {
		return err
	}

	rows, err := st.ListBinaryBackupSealedPasswords(ctx)
	if err != nil {
		return fmt.Errorf("list binary backup passwords: %w", err)
	}
	for _, p := range rows {
		ns, done, err := reseal(oldBox, newBox, p.Sealed, secret.BinaryBackupPasswordAAD(p.ID))
		if err != nil {
			return fmt.Errorf("binary backup %d password: %w", p.ID, err)
		}
		if done {
			continue
		}
		if err := st.SetBinaryBackupPassword(ctx, p.ID, ns); err != nil {
			return fmt.Errorf("binary backup %d: store re-sealed password: %w", p.ID, err)
		}
	}
	logger.Info("rotated binary backup passwords", "count", len(rows))
	return nil
}

func rotateCertificateCapturePasswords(ctx context.Context, st *sqlite.Store, oldBox, newBox *secret.Box, logger *slog.Logger) error {
	rows, err := st.ListCertificateCaptureSecrets(ctx)
	if err != nil {
		return fmt.Errorf("list certificate capture passwords: %w", err)
	}
	for _, p := range rows {
		aad := secret.CertificateCapturePasswordAAD(p.Binding.DeviceID, p.Binding.InstanceID, p.OperationID)
		sealed, done, err := reseal(oldBox, newBox, p.Sealed, aad)
		if err != nil {
			return fmt.Errorf("certificate capture %s password: %w", p.OperationID, err)
		}
		if !done {
			if err := st.CompareAndSwapCertificateSecret(ctx, p, sealed); err != nil {
				return fmt.Errorf("store rotated certificate capture password: %w", err)
			}
		}
	}
	logger.Info("rotated certificate capture passwords", "count", len(rows))
	return nil
}

// migrateDerivedBackupPasswords converts pre-password_sealed backups to the
// stored scheme: derive under the old key (the last moment that key exists),
// seal under the new one. A backup whose ref is unrecognized cannot be
// migrated — it is reported and left alone rather than failing the rotation,
// since every other secret still needs to move and the row was already
// unrestorable.
func migrateDerivedBackupPasswords(ctx context.Context, st *sqlite.Store, oldBox, newBox *secret.Box, logger *slog.Logger) error {
	rows, err := st.ListBinaryBackupDerivedPasswords(ctx)
	if err != nil {
		return fmt.Errorf("list derive-on-demand binary backup passwords: %w", err)
	}
	migrated, stranded := 0, 0
	for _, p := range rows {
		var label string
		switch p.Ref {
		case backupPasswordRefFor(p.DeviceID):
			label = backupPasswordLabelFor(p.DeviceID)
		case legacyBackupPasswordRef:
			label = legacyBackupPasswordLabel
		default:
			stranded++
			logger.Warn("binary backup uses an unknown password reference and cannot be migrated; it was already unrestorable and stays so",
				"backup", p.ID, "device", p.DeviceID, "ref", p.Ref)
			continue
		}
		pw, err := oldBox.DeriveHex(label, 24)
		if err != nil {
			return fmt.Errorf("binary backup %d: derive its password under the old key: %w", p.ID, err)
		}
		sealed, err := newBox.Seal([]byte(pw), secret.BinaryBackupPasswordAAD(p.ID))
		if err != nil {
			return fmt.Errorf("binary backup %d: seal its migrated password: %w", p.ID, err)
		}
		if err := st.SetBinaryBackupPassword(ctx, p.ID, sealed); err != nil {
			return fmt.Errorf("binary backup %d: store its migrated password: %w", p.ID, err)
		}
		migrated++
	}
	if migrated > 0 {
		logger.Info("migrated derive-on-demand binary backup passwords to the stored scheme (they would not have survived this rotation)",
			"count", migrated)
	}
	if stranded > 0 {
		logger.Warn("some binary backups could not be migrated and remain unrestorable", "count", stranded)
	}
	return nil
}

func rotateUserTOTPSeeds(ctx context.Context, st *sqlite.Store, oldBox, newBox *secret.Box, logger *slog.Logger) error {
	rows, err := st.ListSealedTOTP(ctx)
	if err != nil {
		return fmt.Errorf("list TOTP seeds: %w", err)
	}
	for _, t := range rows {
		ns, done, err := reseal(oldBox, newBox, t.Sealed, secret.UserTOTPAAD(t.UserID))
		if err != nil {
			return fmt.Errorf("user %d TOTP seed: %w", t.UserID, err)
		}
		if done {
			continue
		}
		if err := st.SetSealedTOTP(ctx, t.UserID, ns); err != nil {
			return fmt.Errorf("user %d: store re-sealed TOTP seed: %w", t.UserID, err)
		}
	}
	logger.Info("rotated user TOTP seeds", "count", len(rows))
	return nil
}

func rotateWGPeerKeys(ctx context.Context, st *sqlite.Store, oldBox, newBox *secret.Box, logger *slog.Logger) error {
	rows, err := st.ListWGPeerSealedKeys(ctx)
	if err != nil {
		return fmt.Errorf("list retained WireGuard peer keys: %w", err)
	}
	for _, p := range rows {
		aad := secret.WGPeerKeyAAD(clientCommentPrefix + p.Name)
		ns, done, err := reseal(oldBox, newBox, p.Sealed, aad)
		if err != nil {
			return fmt.Errorf("WireGuard peer %d (%s): %w", p.ID, p.Name, err)
		}
		if done {
			continue
		}
		if err := st.SetWGPeerSealedKey(ctx, p.ID, ns); err != nil {
			return fmt.Errorf("WireGuard peer %d: store re-sealed key: %w", p.ID, err)
		}
	}
	logger.Info("rotated retained WireGuard peer keys", "count", len(rows))
	return nil
}

func rotateBlobStore(ctx context.Context, st *sqlite.Store, blobDir string, oldBox, newBox *secret.Box, logger *slog.Logger) error {
	if blobDir == "" {
		return nil
	}
	if _, err := os.Stat(blobDir); os.IsNotExist(err) {
		return nil // nothing has ever been stored (e.g. no binary backups taken yet)
	}
	oldStore, err := blob.NewOwned(blobDir, oldBox, st.BlobWork)
	if err != nil {
		return fmt.Errorf("open blob store under the current key: %w", err)
	}
	newStore, err := blob.NewOwned(blobDir, newBox, st.BlobWork)
	if err != nil {
		return fmt.Errorf("open blob store under the new key: %w", err)
	}
	oldStore, newStore = oldStore.WithContext(ctx), newStore.WithContext(ctx)
	ids, err := oldStore.List()
	if err != nil {
		return fmt.Errorf("list blob store: %w", err)
	}
	for _, id := range ids {
		if _, err := oldStore.ReencryptTo(id, newStore); err != nil {
			if !errors.Is(err, blob.ErrReencryptSource) {
				return fmt.Errorf("blob %s: re-encrypt under the new key: %w", id, safeRotationError(ctx, err))
			}
			// Already migrated in a previous, interrupted attempt?
			if _, verr := newStore.ReencryptTo(id, newStore); verr == nil {
				// A prior Put may have renamed successfully but failed its
				// directory checkpoint. ReencryptTo creates fresh ciphertext
				// and checkpoints its replacement before activation.
				continue
			} else if !errors.Is(verr, blob.ErrReencryptSource) {
				return fmt.Errorf("blob %s: checkpoint resumed encryption: %w", id, safeRotationError(ctx, verr))
			}
			return fmt.Errorf("blob %s: could not decrypt under the current or in-progress new key", id)
		}
	}
	logger.Info("rotated blob store contents", "count", len(ids))
	return nil
}

// Do not expose filesystem paths or age parser text in maintenance responses.
func safeRotationError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var pathError *os.PathError
	if errors.As(err, &pathError) {
		return errors.New("encrypted file I/O failed")
	}
	if errors.Is(err, blob.ErrReencryptSource) {
		return errors.New("encrypted source authentication failed")
	}
	return errors.New("encrypted replacement write or checkpoint failed")
}
