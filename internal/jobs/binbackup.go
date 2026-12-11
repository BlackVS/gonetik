package jobs

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"github.com/BlackVS/gonetik/internal/backupops"
	"time"

	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/driver"
	"github.com/BlackVS/gonetik/internal/secret"
)

// backupPasswordLabel namespaces the per-device password derivation below.
// Bumped to v2 because v1 derived one password shared by the whole fleet.
const backupPasswordLabel = secret.BinaryBackupPasswordLabel

// backupPasswordLabelFor returns the HKDF label for one device's backup
// password: distinct per device, so a leaked or derived password for one
// router doesn't decrypt another's. Restore re-derives the same value from
// the device id recorded on the backup.
func backupPasswordLabelFor(deviceID int64) string {
	return secret.BinaryBackupPasswordLabelFor(deviceID)
}

// backupPasswordRefFor is the recorded reference for that derivation. Only
// used by the device-side deadman watchdog now (see change.go) — the
// on-device recovery point is never retrieved by gonetik, it self-loads via
// the router's own scheduler, so a derived (not stored) password is fine
// there: nothing needs to survive a later master-key rotation.
func backupPasswordRefFor(deviceID int64) string {
	return secret.BinaryBackupPasswordRefFor(deviceID)
}

// legacyBackupPasswordLabel is the original (v1) derivation: one password
// shared by the whole fleet. Backups recorded with its ref are still
// restorable — the same derivation is replayed on demand — but like every
// derived scheme it cannot survive a master-key rotation.
const legacyBackupPasswordLabel = secret.LegacyBinaryBackupPasswordLabel
const legacyBackupPasswordRef = secret.LegacyBinaryBackupPasswordRef

// backupPasswordSealedRef marks a binary backup as using the current
// scheme: a random password, sealed and stored per-row (see
// secret.BinaryBackupPasswordAAD), rather than deterministically re-derived
// — so it survives a master-key rotation (the rotation just re-seals it
// under the new key). Backups taken before this existed have a NULL
// password_sealed column and fall back to the deprecated per-device
// derivation, which does NOT survive rotation.
const backupPasswordSealedRef = secret.SealedBinaryBackupPasswordRef

// BinaryBackupResult reports a binary backup outcome.
type BinaryBackupResult = backupops.BinaryBackupResult

// BinaryBackup saves a binary backup on the device, pulls it over SFTP,
// verifies it, stores it age-encrypted in the blob store, records metadata,
// and removes the plaintext .backup from the router's flash.
func (e *Engine) BinaryBackup(ctx context.Context, dev domain.Device, reason string) (BinaryBackupResult, error) {
	return e.binaryBackup(ctx, dev, reason, false)
}

func (e *Engine) binaryBackup(ctx context.Context, dev domain.Device, reason string, protected bool) (BinaryBackupResult, error) {
	var res BinaryBackupResult
	if e.Blob == nil || e.Box == nil {
		return res, fmt.Errorf("binary backup requires the blob store (run under the daemon)")
	}

	ctx, release, err := e.claimDeviceForOp(ctx, dev.ID)
	if err != nil {
		return res, err
	}
	defer release()

	sess, err := e.Dialer.Dial(ctx, dev)
	if err != nil {
		e.setDeviceStatus(ctx, dev.ID, domain.StatusUnreachable)
		return res, fmt.Errorf("%w: %w", ErrDeviceUnreachable, err)
	}
	defer sess.Close()

	bb, ok := sess.(driver.BinaryBackuper)
	if !ok {
		return res, fmt.Errorf("driver %q cannot make binary backups", dev.Driver)
	}
	facts, err := sess.Facts(ctx)
	if err != nil {
		return res, fmt.Errorf("facts: %w", err)
	}

	// A fresh random password per backup (not derived from the master key),
	// so a later master-key rotation only needs to re-seal the stored copy
	// below, never re-derive-and-hope it matches what's already baked into
	// this specific on-router .backup file.
	passwordBytes := make([]byte, 24)
	if _, err := rand.Read(passwordBytes); err != nil {
		return res, err
	}
	password := hex.EncodeToString(passwordBytes)
	name := fmt.Sprintf("gonetik-%d", time.Now().UnixNano())
	remote := name + ".backup"

	if err := bb.SaveBackup(ctx, name, password); err != nil {
		return res, err
	}
	// Always try to remove the plaintext .backup from flash, even on failure.
	defer func() { _ = bb.RemoveFile(context.WithoutCancel(ctx), remote) }()

	var buf bytes.Buffer
	if err := bb.PullFile(ctx, remote, &buf); err != nil {
		return res, fmt.Errorf("pull backup: %w", err)
	}
	sum := sha256.Sum256(buf.Bytes())
	res.SHA256 = hex.EncodeToString(sum[:])
	res.SizeBytes = int64(buf.Len())

	blobID, err := blob.NewID()
	if err != nil {
		return res, err
	}
	ctx, releaseArtifacts, err := e.Store.AcquireArtifacts(ctx, true)
	if err != nil {
		return res, err
	}
	defer releaseArtifacts()
	if err := e.Store.ReserveBinaryBlob(ctx, blobID); err != nil {
		return res, err
	}
	published := false
	defer func() {
		if !published {
			if _, err := e.Store.DeletePrunedBlob(context.WithoutCancel(ctx), blobID, e.Blob.Delete); err != nil {
				e.Logger.Warn("failed backup file cleanup queued for retry", "blob", blobID, "error", err)
			}
		}
	}()
	if _, err := e.Blob.WithContext(ctx).Put(blobID, bytes.NewReader(buf.Bytes())); err != nil {
		return res, fmt.Errorf("store blob: %w", err)
	}
	res.BackupID, err = e.Store.PublishBinaryBackup(ctx, domain.BinaryBackup{
		DeviceID: dev.ID, OSVersion: facts.OSVersion, BlobID: blobID, SHA256: res.SHA256,
		SizeBytes: res.SizeBytes, Reason: reason, Protected: protected,
	}, func(id int64) ([]byte, error) {
		return e.Box.Seal([]byte(password), secret.BinaryBackupPasswordAAD(id))
	})
	if err != nil {
		return BinaryBackupResult{}, fmt.Errorf("publish binary backup: %w", err)
	}
	published = true
	e.Logger.Info("binary backup stored", "device", dev.Name, "id", res.BackupID,
		"size", res.SizeBytes, "os", facts.OSVersion)
	return res, nil
}

// resolveBinaryBackupPassword recovers the exact password RouterOS used to
// AES-encrypt a given backup: the sealed-and-stored value if the backup used
// the current scheme, or (for backups taken before that column existed) the
// deprecated per-device derivation.
//
// The deprecated path re-derives from whatever key is loaded now, so it is
// only correct while that is still the key the backup was taken under. It
// survives a rotation because rotation migrates these rows to the sealed
// scheme while it still holds the old key (see migrateDerivedBackupPasswords)
// — but a key file replaced by hand, outside `gonetik key rotate`, skips that
// migration and strands them: the derivation then returns a plausible,
// wrong password and RouterOS rejects the restore.
func (e *Engine) resolveBinaryBackupPassword(backupID, deviceID int64, passwordRef string, passwordSealed []byte) (string, error) {
	return secret.ResolveBinaryBackupPassword(e.Box, backupID, deviceID, passwordRef, passwordSealed)
}

// binaryBackupTask is the queue entry point for scheduled binary backups.
func binaryBackupTask(ctx context.Context, e *Engine, run domain.JobRun) (string, error) {
	dev, err := e.Store.GetDevice(ctx, run.DeviceID)
	if err != nil {
		return "", err
	}
	reason := "scheduled"
	if run.DefinitionID == 0 {
		reason = "manual"
	}
	res, err := e.binaryBackup(ctx, dev, reason, run.ProtectBackup)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("binary backup %d stored (%d bytes)", res.BackupID, res.SizeBytes), nil
}
