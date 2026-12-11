package recoveryexport

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/BlackVS/gonetik/internal/stateaccess"
)

// recoveryTreeInventory checks the complete tree before either trusting it or
// deleting anything. Partial extraction permits only inventoried file prefixes.
// The operation lock and fenced external writers are required throughout.
func recoveryTreeInventory(ctx context.Context, root string, m InstanceManifest, complete bool) ([]string, error) {
	files := map[string]InstanceFile{}
	dirs := map[string]bool{".": true, "state": true}
	markers := map[string]bool{stateaccess.RecoveryMarker: true, "state/" + stateaccess.RecoveryMarker: true}
	for _, f := range m.Files {
		files[f.Path] = f
		for d := filepath.Dir(filepath.FromSlash(f.Path)); d != "."; d = filepath.Dir(d) {
			dirs[filepath.ToSlash(d)] = true
		}
	}
	var paths []string
	seen := map[string]bool{}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Mode().Perm()&0077 != 0 {
			return errors.New("recovery staging is no longer private")
		}
		if entry.IsDir() {
			if !dirs[rel] {
				return errors.New("uninventoried recovery directory")
			}
		} else {
			if !info.Mode().IsRegular() || !instanceSingleLink(info) {
				return errors.New("linked or special recovery payload")
			}
			item, ok := files[rel]
			if !ok && !markers[rel] {
				return errors.New("uninventoried recovery file")
			}
			if ok {
				if info.Size() > item.Size || complete && info.Size() != item.Size {
					return errors.New("recovery payload size differs")
				}
				if complete {
					observed, e := hashInstanceCaptureFile(ctx, path, item.Path, item.Size)
					if e != nil || observed != item {
						return errors.New("recovery payload content differs")
					}
				}
			} else if info.Size() > 4096 {
				return errors.New("invalid recovery gate")
			}
		}
		seen[rel] = true
		if rel != "." {
			paths = append(paths, path)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if complete {
		for name := range files {
			if !seen[name] {
				return nil, errors.New("incomplete recovery payload inventory")
			}
		}
		for name := range markers {
			if !seen[name] {
				return nil, errors.New("recovery gate is missing")
			}
		}
	}
	return paths, nil
}

func verifyRecoveryStage(ctx context.Context, operation string, m InstanceManifest) error {
	root := filepath.Join(operation, "payloads")
	if checkPath(root, true) != nil {
		return errors.New("recovery payload tree is missing or linked")
	}
	_, err := recoveryTreeInventory(ctx, root, m, true)
	return err
}

// DiscardInstanceRecoveryStaging deletes only inventoried plaintext. The command
// requires explicit confirmation; ciphertext and signed metadata remain. It can
// resume interrupted deletion and restaging revalidates the original ciphertext.
func DiscardInstanceRecoveryStaging(ctx context.Context, directory string) error {
	if runtime.GOOS != "linux" {
		return errors.New("recovery staging cleanup requires Linux")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	operation, owner, _, err := openRecoveryStageOperation(ctx, directory, false)
	if err != nil {
		return err
	}
	defer owner.Close()
	// Preparation owns another plaintext copy and publication may own a live root.
	for _, name := range []string{"preparation.json", "working", "publication.json"} {
		if _, e := os.Lstat(filepath.Join(operation, name)); !os.IsNotExist(e) {
			return errors.New("prepared or published installation remains; discard-staging cannot remove all plaintext and is refused")
		}
	}
	record, err := readRecoveryStageRecord(operation)
	if err != nil {
		return err
	}
	switch record.Phase {
	case "extracting", "staged", "discarding", "discarded":
	default:
		return errors.New("no owned recovery plaintext is ready for cleanup")
	}
	raw, err := readCaptureBytes(filepath.Join(operation, "manifest.json"), DefaultInstanceValidationLimits().ManifestBytes)
	if err != nil {
		return err
	}
	sig, err := readCaptureBytes(filepath.Join(operation, "manifest.sig"), ed25519.SignatureSize)
	if err != nil {
		return err
	}
	signer, err := hex.DecodeString(record.Signer)
	if err != nil || !ed25519.Verify(signer, append([]byte(InstanceSignatureDomain), raw...), sig) {
		return errors.New("invalid recovery cleanup manifest signature")
	}
	m, err := validateInstanceManifest(ctx, raw, DefaultInstanceValidationLimits())
	if err != nil || recoveryStagePaths(m) != nil {
		return errors.New("invalid recovery cleanup inventory")
	}
	// Preserve a checked rollback ciphertext before removing plaintext.
	archive := filepath.Join(operation, "archive.tar.age")
	observed, err := hashInstanceCaptureFile(ctx, archive, "archive.tar.age", record.CiphertextBytes)
	if err != nil || observed.SHA256 != record.SHA256 || observed.Size != record.CiphertextBytes {
		return errors.New("original recovery ciphertext is missing or changed; cleanup refused")
	}
	root := filepath.Join(operation, "payloads")
	var paths []string
	if _, err = os.Lstat(root); !os.IsNotExist(err) {
		if checkPath(root, true) != nil {
			return errors.New("invalid recovery payload root")
		}
		paths, err = recoveryTreeInventory(ctx, root, m, false)
		if err != nil {
			return err
		}
	}
	record.Phase = "discarding"
	if err = writeRecoveryStageRecord(operation, record); err != nil {
		return err
	}
	// The gates survive cleanup. They are removed only by future activation, never
	// by a failed/restarted plaintext cleanup.
	sort.Slice(paths, func(i, j int) bool { return len(paths[i]) > len(paths[j]) })
	for _, path := range paths {
		if err = ctx.Err(); err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		if rel == "state" || strings.HasSuffix(filepath.ToSlash(rel), "/"+stateaccess.RecoveryMarker) || rel == stateaccess.RecoveryMarker {
			continue
		}
		if err = os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if err = prepareRecoveryPayloadRoot(root); err != nil {
		return err
	}
	record.Phase = "discarded"
	return writeRecoveryStageRecord(operation, record)
}
