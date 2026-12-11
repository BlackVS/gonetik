package recoveryexport

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

type InstanceInstallationResult struct {
	OperationID       string `json:"operation_id"`
	SnapshotID        string `json:"snapshot_id"`
	Target            string `json:"target"`
	Phase             string `json:"phase"`
	AutomaticWorkHeld bool   `json:"automatic_work_held_at_handoff"`
}

type instancePublicationRecord struct {
	Version           int    `json:"version"`
	OperationID       string `json:"operation_id"`
	SnapshotID        string `json:"snapshot_id"`
	Target            string `json:"target"`
	InventorySHA256   string `json:"inventory_sha256"`
	DirectoryIdentity string `json:"directory_identity"`
	Phase             string `json:"phase"`
}

// PublishInstanceRecovery revalidates under operation ownership and publishes a
// separate quarantined copy. The prepared tree and rollback archive remain intact.
func PublishInstanceRecovery(ctx context.Context, o InstanceRecoveryStageOptions, limits InstallationValidationLimits) (InstanceInstallationResult, error) {
	return publishInstanceRecovery(ctx, o, limits, nil)
}

func publishInstanceRecovery(ctx context.Context, o InstanceRecoveryStageOptions, limits InstallationValidationLimits, step func(string) error) (result InstanceInstallationResult, err error) {
	_, err = validateInstallationThen(ctx, o, limits, func(operation string, p instancePreparationRecord, layout InstanceRecoveryLayout, validation InstallationValidationReport) error {
		parent := filepath.Dir(p.Target)
		if checkPath(parent, true) != nil {
			return errors.New("publication parent must exist without links")
		}
		info, e := os.Stat(parent)
		if e != nil || info.Mode().Perm()&0022 != 0 {
			return errors.New("publication parent must not be writable by other users")
		}
		if e = sameInstallationFilesystem(operation, parent); e != nil {
			return e
		}
		recordPath := filepath.Join(operation, "publication.json")
		staging := filepath.Join(operation, "installing")
		var record instancePublicationRecord
		if _, e = os.Lstat(recordPath); os.IsNotExist(e) {
			for _, path := range []string{p.Target, staging} {
				if _, e = os.Lstat(path); !os.IsNotExist(e) {
					return errors.New("publication refuses an existing destination or unowned copy")
				}
			}
			record = instancePublicationRecord{Version: 1, OperationID: p.OperationID, SnapshotID: p.SnapshotID, Target: p.Target, InventorySHA256: validation.PreparedInventorySHA256, Phase: "copying"}
			if e = saveInstallationRecord(operation, "publication.json", record); e != nil {
				return e
			}
		} else if e != nil || readCaptureJSON(recordPath, 16384, &record) != nil {
			return errors.New("invalid publication record")
		}
		if !publicationMatches(record, p, validation) {
			return errors.New("publication identity differs")
		}
		if _, e = os.Lstat(filepath.Join(operation, "activation.json")); !os.IsNotExist(e) {
			return errors.New("activation has started; resume activate instead of publish")
		}
		if record.Phase == "copying" {
			if _, e = os.Lstat(p.Target); !os.IsNotExist(e) {
				return errors.New("publication destination already exists")
			}
			var total int64
			for _, f := range p.Files {
				total += f.Size
			}
			if e = instanceArchiveSpace(operation, total); e != nil {
				return e
			}
			if e = ensurePreparationGates(staging); e != nil {
				return e
			}
			if _, e = inventoryPreparedTree(ctx, staging, layout, nil, false); e != nil {
				return e
			}
			for _, f := range p.Files {
				dest := filepath.Join(staging, filepath.FromSlash(f.Path))
				if _, e = os.Lstat(dest); e == nil {
					if e = matchInstallationFile(ctx, dest, f); e != nil {
						return e
					}
					continue
				} else if !os.IsNotExist(e) {
					return e
				}
				if e = os.MkdirAll(filepath.Dir(dest), 0700); e != nil {
					return e
				}
				tmp := filepath.Join(operation, "publication-file.next")
				if e = removePreparationScratch(tmp, o.Limits.PayloadBytes); e != nil {
					return e
				}
				n, digest, e := copyRecoveryCiphertext(ctx, filepath.Join(operation, "working", filepath.FromSlash(f.Path)), tmp, f.Size)
				if e != nil || n != f.Size || digest != f.SHA256 {
					return errors.New("publication copy differs from prepared inventory")
				}
				if e = os.Rename(tmp, dest); e != nil {
					return e
				}
				if e = syncInstanceDirectory(filepath.Dir(dest)); e != nil {
					return e
				}
			}
			if _, e = inventoryPreparedTree(ctx, staging, layout, p.Files, true); e != nil {
				return e
			}
			if e = syncRecoveryTree(ctx, staging); e != nil {
				return e
			}
			record.DirectoryIdentity, e = installationDirectoryIdentity(staging)
			if e != nil {
				return e
			}
			record.Phase = "ready"
			if e = saveInstallationRecord(operation, "publication.json", record); e != nil {
				return e
			}
			if e = installationStep(ctx, step, "publication-ready"); e != nil {
				return e
			}
		}
		if record.Phase == "ready" {
			if _, e = os.Lstat(p.Target); os.IsNotExist(e) {
				if e = verifyInstallationDirectory(staging, record.DirectoryIdentity); e != nil {
					return e
				}
				if _, e = inventoryPreparedTree(ctx, staging, layout, p.Files, true); e != nil {
					return e
				}
				if e = ctx.Err(); e != nil {
					return e
				}
				if e = publishInstallationDirectory(staging, p.Target); e != nil {
					return errors.New("cannot publish without replacing the destination")
				}
			} else if e != nil {
				return e
			}
			if e = verifyInstallationDirectory(p.Target, record.DirectoryIdentity); e != nil {
				return e
			}
			if _, e = inventoryPreparedTree(ctx, p.Target, layout, p.Files, true); e != nil {
				return e
			}
			if e = syncInstanceDirectory(parent); e != nil {
				return e
			}
			if e = syncInstanceDirectory(operation); e != nil {
				return e
			}
			if e = installationStep(ctx, step, "publication-renamed"); e != nil {
				return e
			}
			record.Phase = "published"
			if e = saveInstallationRecord(operation, "publication.json", record); e != nil {
				return e
			}
		}
		if e = verifyInstallationDirectory(p.Target, record.DirectoryIdentity); e != nil {
			return e
		}
		if _, e = inventoryPreparedTree(ctx, p.Target, layout, p.Files, true); e != nil {
			return e
		}
		result = installationResult(p, "published")
		return nil
	})
	if err != nil {
		return InstanceInstallationResult{}, err
	}
	return result, nil
}

func publicationMatches(r instancePublicationRecord, p instancePreparationRecord, v InstallationValidationReport) bool {
	return r.Version == 1 && r.OperationID == p.OperationID && r.SnapshotID == p.SnapshotID && r.Target == p.Target && r.InventorySHA256 == v.PreparedInventorySHA256 && (r.Phase == "copying" || r.Phase == "ready" || r.Phase == "published") && (r.Phase == "copying" || r.DirectoryIdentity != "")
}

func installationDirectoryIdentity(path string) (string, error) {
	if checkPath(path, true) != nil {
		return "", errors.New("invalid installation directory")
	}
	info, e := os.Stat(path)
	if e != nil {
		return "", e
	}
	if info.Mode().Perm()&0077 != 0 {
		return "", errors.New("installation directory must remain private")
	}
	id, _, e := instanceFileIdentity(info)
	return id, e
}

func verifyInstallationDirectory(path, identity string) error {
	id, e := installationDirectoryIdentity(path)
	if e != nil || id != identity {
		return errors.New("installation directory was replaced or is not private")
	}
	return nil
}

func matchInstallationFile(ctx context.Context, path string, want InstanceFile) error {
	got, e := hashInstanceCaptureFile(ctx, path, want.Path, want.Size)
	if e != nil || got != want {
		return errors.New("installation file differs from its recorded inventory")
	}
	return nil
}

func saveInstallationRecord(operation, name string, value any) error {
	raw, e := json.Marshal(value)
	if e != nil {
		return e
	}
	if len(raw) > 32<<20 {
		return errors.New("installation record exceeds limit")
	}
	return replacePreparationFile(operation, filepath.Join(operation, name), raw)
}

func installationResult(p instancePreparationRecord, phase string) InstanceInstallationResult {
	return InstanceInstallationResult{p.OperationID, p.SnapshotID, p.Target, phase, true}
}

func installationStep(ctx context.Context, step func(string) error, name string) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if step != nil {
		return step(name)
	}
	return nil
}
