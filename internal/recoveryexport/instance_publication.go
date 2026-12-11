package recoveryexport

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/BlackVS/gonetik/internal/fsperm"
)

func syncInstanceDirectory(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func checkInstanceOutput(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	entries, err := f.ReadDir(7)
	if err != nil && err != io.EOF {
		return err
	}
	if len(entries) > 6 {
		return errors.New("output directory contains unowned entries")
	}
	for _, entry := range entries {
		switch entry.Name() {
		case ".gonetik-state.lock", "archive.tar.age", "archive.tar.age.partial", "ciphertext.writing", "receipt.json", "receipt.writing":
		default:
			return errors.New("output directory contains unowned entries")
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() {
			return errors.New("output entries must be regular files")
		}
	}
	return nil
}

func removeInstancePartials(dir string) error {
	for _, name := range []string{"ciphertext.writing", "archive.tar.age.partial", "receipt.writing"} {
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !os.IsNotExist(err) {
			return errors.New("owned instance partial cleanup requires reconciliation")
		}
	}
	return nil
}

func prepareInstanceReceipt(dir string, receipt InstanceArchiveReceipt, ops instancePublicationOps) error {
	raw, err := json.Marshal(receipt)
	if err != nil {
		return err
	}
	temp := filepath.Join(dir, "receipt.writing")
	f, err := ops.archive.create(temp)
	if err != nil {
		return errors.New("cannot create instance publication receipt")
	}
	defer f.Close()
	if n, err := f.Write(raw); err != nil || n != len(raw) {
		return errors.New("cannot write instance publication receipt")
	}
	if err = f.Sync(); err != nil {
		return errors.New("cannot sync instance publication receipt")
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = ops.archive.link(temp, filepath.Join(dir, "receipt.json")); err != nil {
		return errors.New("cannot publish instance receipt without overwrite")
	}
	return ops.syncDir(dir)
}

func readInstanceReceipt(dir string, expected InstanceArchiveReceipt, limits InstanceValidationLimits) (InstanceArchiveReceipt, error) {
	path := filepath.Join(dir, "receipt.json")
	if checkPath(path, false) != nil {
		return InstanceArchiveReceipt{}, errors.New("instance publication receipt is unavailable")
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return InstanceArchiveReceipt{}, err
	}
	defer f.Close()
	if fsperm.CheckPrivateFile(f) != nil {
		return InstanceArchiveReceipt{}, errors.New("instance publication receipt must be private")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 4097))
	var saved InstanceArchiveReceipt
	if err != nil || len(raw) > 4096 || !decodeCertificateJSON(raw, &saved) || saved.CiphertextBytes <= 0 || saved.CiphertextBytes > limits.CiphertextBytes || !instanceHex(saved.SHA256, 64) {
		return saved, errors.New("invalid instance publication receipt")
	}
	expected.CiphertextBytes, expected.SHA256 = saved.CiphertextBytes, saved.SHA256
	if saved != expected {
		return saved, errors.New("instance publication belongs to different assembly inputs")
	}
	// A previous attempt may have lost acknowledgement of its receipt fsync.
	if err = f.Sync(); err != nil {
		return saved, err
	}
	return saved, nil
}

func reconcileInstancePublication(ctx context.Context, dir string, expected InstanceArchiveReceipt, limits InstanceValidationLimits, ops instancePublicationOps) (result InstanceArchiveResult, err error) {
	saved, err := readInstanceReceipt(dir, expected, limits)
	if err != nil {
		return result, err
	}
	final := filepath.Join(dir, "archive.tar.age")
	candidate := filepath.Join(dir, "archive.tar.age.partial")
	path := final
	if _, statErr := os.Lstat(final); os.IsNotExist(statErr) {
		path = candidate
	} else if statErr != nil {
		return result, statErr
	}
	if err = verifyInstanceCiphertext(ctx, path, saved); err != nil {
		return result, err
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	if path == candidate {
		if err = ops.archive.link(candidate, final); err != nil {
			return result, errors.New("cannot publish instance archive without overwrite")
		}
	}
	result = InstanceArchiveResult{Path: final, InstanceArchiveReceipt: saved}
	if err = ops.syncDir(dir); err != nil {
		return result, errors.New("instance archive linked but directory durability requires reconciliation")
	}
	if err = removeInstancePartials(dir); err != nil {
		return result, err
	}
	return result, ops.syncDir(dir)
}

func verifyInstanceCiphertext(ctx context.Context, path string, receipt InstanceArchiveReceipt) error {
	if checkPath(path, false) != nil {
		return errors.New("prepared instance ciphertext is unavailable")
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil || before.Size() != receipt.CiphertextBytes || fsperm.CheckPrivateFile(f) != nil {
		return errors.New("prepared instance ciphertext differs from its receipt")
	}
	reader := &validationReader{ctx: ctx, r: f, limit: receipt.CiphertextBytes, digest: sha256.New()}
	if n, err := io.Copy(io.Discard, reader); err != nil || n != receipt.CiphertextBytes || hex.EncodeToString(reader.digest.Sum(nil)) != receipt.SHA256 {
		return errors.New("prepared instance ciphertext failed readback")
	}
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(before, after) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return errors.New("prepared instance ciphertext changed during readback")
	}
	return f.Sync()
}
