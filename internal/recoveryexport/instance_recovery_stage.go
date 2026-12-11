package recoveryexport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"filippo.io/age"
	"github.com/BlackVS/gonetik/internal/fsperm"
	"github.com/BlackVS/gonetik/internal/stateaccess"
)

type InstanceRecoveryStageOptions struct {
	OperationDirectory string
	Archive            string // Required only for a new operation. Retries use the owned copy.
	Identity           *age.X25519Identity
	Signer             ed25519.PublicKey
	Limits             InstanceValidationLimits
}

type InstanceRecoveryStageResult struct {
	InstanceValidationResult
	OperationDirectory string `json:"operation_directory"`
	PayloadDirectory   string `json:"payload_directory"`
	Phase              string `json:"phase"`
}

type instanceRecoveryStageRecord struct {
	Format          string `json:"format"`
	Version         int    `json:"version"`
	Phase           string `json:"phase"`
	Recipient       string `json:"recipient"`
	Signer          string `json:"signer"`
	CiphertextBytes int64  `json:"ciphertext_bytes"`
	SHA256          string `json:"sha256"`
}

// StageInstanceRecovery retains ciphertext and verifies authenticated EOF before
// creating any plaintext. Extraction repeats the same validator. The caller must
// fence noncooperating filesystem writers for the complete operation lifetime.
// No archived database or executable is opened as such.
func StageInstanceRecovery(ctx context.Context, o InstanceRecoveryStageOptions) (InstanceRecoveryStageResult, error) {
	return stageInstanceRecovery(ctx, o, instanceArchiveSpace)
}

func stageInstanceRecovery(ctx context.Context, o InstanceRecoveryStageOptions, space func(string, int64) error) (InstanceRecoveryStageResult, error) {
	return stageInstanceRecoveryThen(ctx, o, space, nil)
}

// after runs only after complete authentication and payload verification, while
// the staging operation's exclusive owner is still held.
func stageInstanceRecoveryThen(ctx context.Context, o InstanceRecoveryStageOptions, space func(string, int64) error, after func(string, InstanceManifest, []byte) error) (InstanceRecoveryStageResult, error) {
	return stageInstanceRecoveryMode(ctx, o, space, after, false)
}

func stageInstanceRecoveryMode(ctx context.Context, o InstanceRecoveryStageOptions, space func(string, int64) error, after func(string, InstanceManifest, []byte) error, requireStaged bool) (InstanceRecoveryStageResult, error) {
	var result InstanceRecoveryStageResult
	if requireStaged && o.Archive != "" {
		return result, errors.New("validation requires existing staging")
	}
	if runtime.GOOS != "linux" || o.Identity == nil || len(o.Signer) != ed25519.PublicKeySize || !validInstanceLimits(o.Limits) {
		return result, errors.New("recovery staging requires Linux, trusted keys and bounded limits")
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	operation, owner, fresh, err := openRecoveryStageOperation(ctx, o.OperationDirectory, o.Archive != "")
	if err != nil {
		return result, err
	}
	defer owner.Close()
	result.OperationDirectory = operation
	result.PayloadDirectory = filepath.Join(operation, "payloads")
	record := instanceRecoveryStageRecord{Format: "gonetik-instance-staging", Version: 1, Phase: "copying", Recipient: o.Identity.Recipient().String(), Signer: hex.EncodeToString(o.Signer)}
	if fresh {
		if err = writeRecoveryStageRecord(operation, record); err != nil {
			return result, err
		}
		if err = space(operation, o.Limits.CiphertextBytes+o.Limits.PayloadBytes); err != nil {
			return result, err
		}
		record.CiphertextBytes, record.SHA256, err = copyRecoveryCiphertext(ctx, o.Archive, filepath.Join(operation, "archive.tar.age"), o.Limits.CiphertextBytes)
		if err != nil {
			return result, err
		}
		record.Phase = "copied"
		if err = writeRecoveryStageRecord(operation, record); err != nil {
			return result, err
		}
	} else {
		if o.Archive != "" {
			return result, errors.New("retry without --archive; the operation owns its original ciphertext")
		}
		record, err = readRecoveryStageRecord(operation)
		if err != nil {
			return result, err
		}
		if record.Recipient != o.Identity.Recipient().String() || record.Signer != hex.EncodeToString(o.Signer) {
			return result, errors.New("recovery retry requires the original trusted signer and recipient")
		}
		if record.Phase != "copied" && record.Phase != "discarded" && record.Phase != "staged" {
			return result, errors.New("incomplete staging: discard owned plaintext explicitly before retry; an incomplete ciphertext copy requires a new operation")
		}
	}
	if requireStaged && record.Phase != "staged" {
		return result, errors.New("validation requires completed staging")
	}
	archive := filepath.Join(operation, "archive.tar.age")
	input, err := openPrivateRecoveryFile(archive)
	if err != nil {
		return result, err
	}
	defer input.Close()
	var manifest InstanceManifest
	var rawManifest, signature []byte
	verified, err := validateInstanceArchive(ctx, input, o.Identity, o.Signer, o.Limits, &instanceValidationSink{manifest: func(m InstanceManifest, raw, sig []byte) error {
		if err := recoveryStagePaths(m); err != nil {
			return err
		}
		manifest, rawManifest, signature = m, raw, sig
		return nil
	}})
	if err != nil {
		if ctx.Err() != nil {
			return result, ctx.Err()
		}
		return result, errInvalidInstanceArchive
	}
	if verified.SHA256 != record.SHA256 || verified.CiphertextBytes != record.CiphertextBytes {
		return result, errors.New("owned ciphertext differs from its durable provenance")
	}
	result.InstanceValidationResult = verified
	if record.Phase == "staged" {
		for name, want := range map[string][]byte{"manifest.json": rawManifest, "manifest.sig": signature} {
			got, e := readCaptureBytes(filepath.Join(operation, name), o.Limits.ManifestBytes)
			if e != nil || !bytes.Equal(got, want) {
				return result, errors.New("staged recovery metadata differs from authenticated archive")
			}
		}
		if err = verifyRecoveryStage(ctx, operation, manifest); err != nil {
			return result, err
		}
		result.Phase = "staged"
		if after != nil {
			err = after(operation, manifest, rawManifest)
		}
		return result, err
	}
	if err = space(operation, verified.PayloadBytes+o.Limits.ManifestBytes); err != nil {
		return result, err
	}
	for name, data := range map[string][]byte{"manifest.json": rawManifest, "manifest.sig": signature} {
		path := filepath.Join(operation, name)
		if existing, e := readCaptureBytes(path, o.Limits.ManifestBytes); e == nil {
			if !bytes.Equal(existing, data) {
				return result, errors.New("retained recovery metadata differs")
			}
		} else if _, e = os.Lstat(path); !os.IsNotExist(e) {
			return result, errors.New("invalid retained recovery metadata")
		} else if err = writeCaptureFile(path, data); err != nil {
			return result, err
		}
	}
	if _, e := os.Lstat(result.PayloadDirectory); !os.IsNotExist(e) {
		if checkPath(result.PayloadDirectory, true) != nil {
			return result, errors.New("existing recovery payload root is linked or unreadable")
		}
		if _, e = recoveryTreeInventory(ctx, result.PayloadDirectory, InstanceManifest{}, false); e != nil {
			return result, e
		}
	}
	// A restart in this phase requires confirmed cleanup. No incomplete tree is
	// silently accepted or overwritten, even when the last write had completed.
	record.Phase = "extracting"
	if err = writeRecoveryStageRecord(operation, record); err != nil {
		return result, err
	}
	if err = prepareRecoveryPayloadRoot(result.PayloadDirectory); err != nil {
		return result, err
	}
	if _, err = input.Seek(0, io.SeekStart); err != nil {
		return result, err
	}
	buffer := make([]byte, 64<<10)
	sink := &instanceValidationSink{
		payload: func(item InstanceFile, r io.Reader) error {
			path := filepath.Join(result.PayloadDirectory, filepath.FromSlash(item.Path))
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				return err
			}
			file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if err != nil {
				return err
			}
			_, copyErr := io.CopyBuffer(file, r, buffer)
			return errors.Join(copyErr, file.Sync(), file.Close())
		},
	}
	second, err := validateInstanceArchive(ctx, input, o.Identity, o.Signer, o.Limits, sink)
	if err != nil {
		if ctx.Err() != nil {
			return result, ctx.Err()
		}
		return result, errors.New("recovery extraction failed; retain the operation and explicitly discard partial plaintext before retry")
	}
	if second != verified {
		return result, errors.New("archive changed between validation passes")
	}
	if err = verifyRecoveryStage(ctx, operation, manifest); err != nil {
		return result, err
	}
	if err = syncRecoveryTree(ctx, result.PayloadDirectory); err != nil {
		return result, err
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	record.Phase = "staged"
	if err = writeRecoveryStageRecord(operation, record); err != nil {
		return result, err
	}
	result.Phase = "staged"
	if after != nil {
		err = after(operation, manifest, rawManifest)
	}
	return result, err
}

func openRecoveryStageOperation(ctx context.Context, directory string, create bool) (string, *stateaccess.Owner, bool, error) {
	// Operation ownership is outside the gated payload tree, so offline recovery
	// never needs to bypass ordinary state-access quarantine.
	operation, err := filepath.Abs(directory)
	if err != nil || strings.TrimSpace(directory) == "" || checkPath(filepath.Dir(operation), true) != nil {
		return "", nil, false, errors.New("an explicit operation directory beneath an existing unlinked parent is required")
	}
	_, err = os.Lstat(operation)
	fresh := os.IsNotExist(err)
	if fresh {
		if !create {
			return "", nil, false, errors.New("new staging requires --archive")
		}
		if err = os.Mkdir(operation, 0700); err != nil {
			return "", nil, false, err
		}
	} else if err != nil || checkInstanceCaptureFile(filepath.Join(operation, "recovery.json")) != nil {
		return "", nil, false, errors.New("existing destination is not a recovery staging operation")
	}
	info, err := os.Lstat(operation)
	if err != nil || checkPath(operation, true) != nil || info.Mode().Perm()&0077 != 0 {
		return "", nil, false, errors.New("recovery operation must be a private unlinked directory")
	}
	lock := filepath.Join(operation, ".gonetik-state.lock")
	if _, err = os.Lstat(lock); !os.IsNotExist(err) && checkInstanceCaptureFile(lock) != nil {
		return "", nil, false, errors.New("invalid recovery operation lock")
	}
	owner, err := stateaccess.Open(ctx, operation, true)
	if err != nil {
		return "", nil, false, err
	}
	if err = syncInstanceDirectory(filepath.Dir(operation)); err != nil {
		owner.Close()
		return "", nil, false, err
	}
	return operation, owner, fresh, nil
}

func writeRecoveryStageRecord(operation string, record instanceRecoveryStageRecord) error {
	raw, err := json.Marshal(record)
	if err != nil {
		return err
	}
	next := filepath.Join(operation, "recovery.json.next")
	if _, err = os.Lstat(next); !os.IsNotExist(err) {
		if _, err = readCaptureBytes(next, 16<<10); err != nil {
			return err
		}
		if err = os.Remove(next); err != nil {
			return err
		}
	}
	if err = writeCaptureFile(next, raw); err != nil {
		return err
	}
	if err = os.Rename(next, filepath.Join(operation, "recovery.json")); err != nil {
		return err
	}
	return syncInstanceDirectory(operation)
}

func readRecoveryStageRecord(operation string) (instanceRecoveryStageRecord, error) {
	var record instanceRecoveryStageRecord
	if err := readCaptureJSON(filepath.Join(operation, "recovery.json"), 16<<10, &record); err != nil {
		return record, err
	}
	if record.Format != "gonetik-instance-staging" || record.Version != 1 || !instanceHex(record.SHA256, 64) || record.CiphertextBytes <= 0 || record.CiphertextBytes > DefaultInstanceValidationLimits().CiphertextBytes || !instanceHex(record.Signer, 64) {
		return record, errors.New("incomplete or invalid recovery ciphertext record; preserve evidence and start a new operation")
	}
	return record, nil
}

func openPrivateRecoveryFile(path string) (*os.File, error) {
	if checkInstanceCaptureFile(path) != nil {
		return nil, errors.New("recovery input must be an unlinked private regular file")
	}
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !os.SameFile(before, info) || fsperm.CheckPrivateFile(f) != nil || !instanceSingleLink(info) {
		f.Close()
		return nil, errors.New("recovery input changed or is not private")
	}
	return f, nil
}

func copyRecoveryCiphertext(ctx context.Context, source, destination string, maximum int64) (int64, string, error) {
	source, err := filepath.Abs(source)
	if err != nil {
		return 0, "", err
	}
	input, err := openPrivateRecoveryFile(source)
	if err != nil {
		return 0, "", err
	}
	defer input.Close()
	file, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return 0, "", err
	}
	reader := &validationReader{ctx: ctx, r: input, limit: maximum, digest: sha256.New()}
	n, copyErr := io.CopyBuffer(file, reader, make([]byte, 64<<10))
	err = errors.Join(copyErr, file.Sync(), file.Close())
	return n, hex.EncodeToString(reader.digest.Sum(nil)), err
}

func recoveryStagePaths(m InstanceManifest) error {
	for _, f := range m.Files {
		for _, part := range strings.Split(f.Path, "/") {
			if strings.EqualFold(part, stateaccess.RecoveryMarker) || strings.EqualFold(part, ".gonetik-state.lock") {
				return errors.New("archive collides with reserved recovery coordination paths")
			}
		}
	}
	return nil
}

func prepareRecoveryPayloadRoot(root string) error {
	if err := os.MkdirAll(filepath.Join(root, "state"), 0700); err != nil {
		return err
	}
	for _, dir := range []string{root, filepath.Join(root, "state")} {
		marker := filepath.Join(dir, stateaccess.RecoveryMarker)
		if err := writeCaptureFile(marker, []byte("Authenticated recovery staging; activation is not available.\n")); err != nil && !os.IsExist(err) {
			return err
		}
		if checkInstanceCaptureFile(marker) != nil {
			return errors.New("invalid recovery marker")
		}
		if err := syncInstanceDirectory(dir); err != nil {
			return err
		}
	}
	return syncInstanceDirectory(filepath.Dir(root))
}

func syncRecoveryTree(ctx context.Context, root string) error {
	return filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		if entry.IsDir() {
			return syncInstanceDirectory(path)
		}
		return nil
	})
}
