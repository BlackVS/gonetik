package recoveryexport

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"sort"

	"github.com/BlackVS/gonetik/internal/stateaccess"
)

// DiscardInstanceCaptureStaging removes only verified frozen payloads belonging
// to this operation. Its manifest, operation record, ciphertext and permanent
// coordination files remain available as evidence. Interrupted cleanup retries
// use the same immutable manifest and tolerate already removed payloads.
func DiscardInstanceCaptureStaging(ctx context.Context, directory string) error {
	operation, err := filepath.Abs(directory)
	if err != nil || directory == "" || checkPath(operation, true) != nil || checkInstanceCaptureFile(filepath.Join(operation, "operation.json")) != nil || checkInstanceCaptureFile(filepath.Join(operation, ".gonetik-state.lock")) != nil {
		return errors.New("an existing capture operation is required")
	}
	info, err := os.Stat(operation)
	if err != nil || info.Mode().Perm()&0077 != 0 {
		return errors.New("capture operation directory must be private")
	}
	owner, err := stateaccess.Open(ctx, operation, true)
	if err != nil {
		return err
	}
	defer owner.Close()
	var record instanceCaptureRecord
	if err = readCaptureJSON(filepath.Join(operation, "operation.json"), 16<<10, &record); err != nil {
		return err
	}
	if record.Format != "gonetik-instance-capture" || record.Version != 1 || (record.Phase != "staged" && record.Phase != "sealed" && record.Phase != "discarding" && record.Phase != "discarded") {
		return errors.New("only a complete frozen staging inventory can be discarded automatically")
	}
	raw, err := readCaptureBytes(filepath.Join(operation, "manifest.json"), DefaultInstanceValidationLimits().ManifestBytes)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	manifest, err := validateInstanceManifest(ctx, raw, DefaultInstanceValidationLimits())
	if err != nil || manifest.SnapshotID != record.SnapshotID || hex.EncodeToString(sum[:]) != record.ManifestSHA256 {
		return errors.New("capture manifest differs from its operation record")
	}
	payloads := filepath.Join(operation, "payloads")
	if checkPath(payloads, true) != nil {
		return errors.New("capture payload directory is missing or linked")
	}
	lock := filepath.Join(payloads, ".gonetik-state.lock")
	if _, err = os.Lstat(lock); !os.IsNotExist(err) && checkInstanceCaptureFile(lock) != nil {
		return errors.New("invalid staging coordination file")
	}
	stageOwner, err := stateaccess.Open(ctx, payloads, true)
	if err != nil {
		return err
	}
	defer stageOwner.Close()
	seen := 0
	if err = walkInstanceInventory(ctx, payloads, "", manifest, &seen); err != nil {
		return err
	}
	// Verify all remaining files before deleting any of them.
	for _, file := range manifest.Files {
		path := filepath.Join(payloads, filepath.FromSlash(file.Path))
		if _, err = os.Lstat(path); os.IsNotExist(err) {
			continue
		}
		if checkPath(path, false) != nil {
			return errors.New("staged payload is linked or unreadable")
		}
		observed, err := hashInstanceCaptureFile(ctx, path, file.Path, file.Size)
		if err != nil || observed != file {
			return errors.New("staged payload changed; discard refused")
		}
	}
	record.Phase = "discarding"
	if err = writeCaptureRecord(operation, record); err != nil {
		return err
	}
	directories := map[string]bool{}
	for _, file := range manifest.Files {
		if err = ctx.Err(); err != nil {
			return err
		}
		path := filepath.Join(payloads, filepath.FromSlash(file.Path))
		if err = os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		for dir := filepath.Dir(path); dir != payloads; dir = filepath.Dir(dir) {
			directories[dir] = true
		}
	}
	var ordered []string
	for dir := range directories {
		ordered = append(ordered, dir)
	}
	sort.Slice(ordered, func(i, j int) bool { return len(ordered[i]) > len(ordered[j]) })
	for _, dir := range ordered {
		if err = ctx.Err(); err != nil {
			return err
		}
		if err = os.Remove(dir); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if err = syncInstanceDirectory(payloads); err != nil {
		return err
	}
	record.Phase = "discarded"
	return writeCaptureRecord(operation, record)
}

// InstanceCapturePhase reports the recorded phase of a capture operation without
// taking its ownership or changing it: absent, capturing, capture_failed, staged,
// sealed, discarding or discarded. A directory whose record was never written is
// an interrupted capture. A host coordinator uses this to decide whether an
// operation can continue to encryption and upload.
func InstanceCapturePhase(directory string) (string, error) {
	operation, err := filepath.Abs(directory)
	if err != nil || directory == "" {
		return "", errors.New("a capture operation directory is required")
	}
	if _, err = os.Lstat(operation); os.IsNotExist(err) {
		return "absent", nil
	}
	if checkPath(operation, true) != nil {
		return "", errors.New("invalid capture operation directory")
	}
	path := filepath.Join(operation, "operation.json")
	if _, err = os.Lstat(path); os.IsNotExist(err) {
		return "capturing", nil
	}
	if checkInstanceCaptureFile(path) != nil {
		return "", errors.New("invalid capture operation record")
	}
	var record instanceCaptureRecord
	if err = readCaptureJSON(path, 16<<10, &record); err != nil {
		return "", err
	}
	if record.Format != "gonetik-instance-capture" || record.Version != 1 {
		return "", errors.New("unsupported capture operation record")
	}
	switch record.Phase {
	case "capturing", "capture_failed", "staged", "sealed", "discarding", "discarded":
		return record.Phase, nil
	}
	return "", errors.New("unknown capture operation phase")
}
