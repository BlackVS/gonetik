package recoveryexport

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/stateaccess"
	passwd "github.com/BlackVS/gonetik/deps/gosec2fa/password"
)

type InstanceActivationOptions struct {
	BootstrapUser     string
	BootstrapPassword []byte
}

type instanceActivationRecord struct {
	Version         int          `json:"version"`
	OperationID     string       `json:"operation_id"`
	SnapshotID      string       `json:"snapshot_id"`
	Target          string       `json:"target"`
	InventorySHA256 string       `json:"inventory_sha256"`
	BootstrapUser   string       `json:"bootstrap_user,omitempty"`
	Database        InstanceFile `json:"database"`
	Phase           string       `json:"phase"`
}

// ActivateInstanceRecovery makes an explicitly published installation accessible.
// It never starts software or enables automatic work. The caller must fence the
// original instance and other administrators for this offline operation.
func ActivateInstanceRecovery(ctx context.Context, o InstanceRecoveryStageOptions, limits InstallationValidationLimits, options InstanceActivationOptions) (InstanceInstallationResult, error) {
	return activateInstanceRecovery(ctx, o, limits, options, nil)
}

func activateInstanceRecovery(ctx context.Context, o InstanceRecoveryStageOptions, limits InstallationValidationLimits, options InstanceActivationOptions, step func(string) error) (result InstanceInstallationResult, err error) {
	if options.BootstrapUser != "" && !validBootstrapUser(options.BootstrapUser) || options.BootstrapUser == "" && len(options.BootstrapPassword) != 0 {
		return result, errors.New("invalid bootstrap account")
	}
	_, err = validateInstallationThen(ctx, o, limits, func(operation string, p instancePreparationRecord, layout InstanceRecoveryLayout, v InstallationValidationReport) error {
		var published instancePublicationRecord
		if readCaptureJSON(filepath.Join(operation, "publication.json"), 16384, &published) != nil || !publicationMatches(published, p, v) || published.Phase != "published" {
			return errors.New("completed publication required before activation")
		}
		if e := verifyInstallationDirectory(p.Target, published.DirectoryIdentity); e != nil {
			return e
		}
		marker := filepath.Join(p.Target, "data", stateaccess.RecoveryMarker)
		recordPath := filepath.Join(operation, "activation.json")
		var a instanceActivationRecord
		_, e := os.Lstat(recordPath)
		if os.IsNotExist(e) {
			if _, e = inventoryPreparedTree(ctx, p.Target, layout, p.Files, true); e != nil {
				return e
			}
			if options.BootstrapUser != "" && (len(options.BootstrapPassword) < 12 || len(options.BootstrapPassword) > 1024) {
				return errors.New("bootstrap requires a password of 12 to 1024 bytes")
			}
			database, e := prepareActivationDatabase(ctx, operation, p, options)
			if e != nil {
				return e
			}
			a = instanceActivationRecord{Version: 1, OperationID: p.OperationID, SnapshotID: p.SnapshotID, Target: p.Target, InventorySHA256: v.PreparedInventorySHA256, BootstrapUser: options.BootstrapUser, Database: database, Phase: "prepared"}
			if e = saveInstallationRecord(operation, "activation.json", a); e != nil {
				return e
			}
			if e = installationStep(ctx, step, "activation-prepared"); e != nil {
				return e
			}
		} else if e != nil || readCaptureJSON(recordPath, 16384, &a) != nil {
			return errors.New("invalid activation record")
		}
		if a.Version != 1 || a.OperationID != p.OperationID || a.SnapshotID != p.SnapshotID || a.Target != p.Target || a.InventorySHA256 != v.PreparedInventorySHA256 || a.Database.Path != "data/gonetik.db" || a.Database.Size <= 0 || a.Database.Size > o.Limits.PayloadBytes || !instanceHex(a.Database.SHA256, 64) || (a.Phase != "prepared" && a.Phase != "releasing" && a.Phase != "activated") || options.BootstrapUser != "" && options.BootstrapUser != a.BootstrapUser {
			return errors.New("activation identity differs")
		}
		// Once the data gate has been removed normal writers may change the database.
		// Replays return the historical handoff, never reapply bootstrap or reset holds.
		if _, e = os.Lstat(marker); os.IsNotExist(e) {
			if a.Phase != "releasing" && a.Phase != "activated" {
				return errors.New("activation gate was removed before the durable handoff")
			}
			if e = syncInstanceDirectory(filepath.Dir(marker)); e != nil {
				return e
			}
			a.Phase = "activated"
			if e = saveInstallationRecord(operation, "activation.json", a); e != nil {
				return e
			}
			result = installationResult(p, "activated")
			return nil
		} else if e != nil || a.Phase == "activated" {
			return errors.New("activation gate conflicts with recorded state")
		}
		expected := append([]InstanceFile(nil), p.Files...)
		database := filepath.Join(p.Target, "data/gonetik.db")
		var old InstanceFile
		for i, f := range expected {
			if f.Path == a.Database.Path {
				old = f
				expected[i] = a.Database
			}
		}
		if old.Path == "" {
			return errors.New("missing prepared database inventory")
		}
		if matchInstallationFile(ctx, database, a.Database) != nil {
			if a.Phase != "prepared" {
				return errors.New("activated database differs")
			}
			if _, e = inventoryPreparedTree(ctx, p.Target, layout, p.Files, true); e != nil {
				return e
			}
			scratch := filepath.Join(operation, "activation.db.next")
			if e = matchInstallationFile(ctx, scratch, a.Database); e != nil {
				return e
			}
			if e = ctx.Err(); e != nil {
				return e
			}
			if e = os.Rename(scratch, database); e != nil {
				return e
			}
			if e = syncInstanceDirectory(filepath.Dir(database)); e != nil {
				return e
			}
			if e = syncInstanceDirectory(operation); e != nil {
				return e
			}
		}
		if _, e = inventoryPreparedTree(ctx, p.Target, layout, expected, true); e != nil {
			return e
		}
		if e = installationStep(ctx, step, "activation-database"); e != nil {
			return e
		}
		// The archived executable stays inert until this explicit activation action.
		executable := filepath.Join(p.Target, "software/gonetik")
		if e = os.Chmod(executable, 0700); e != nil {
			return e
		}
		file, e := os.Open(executable)
		if e != nil {
			return e
		}
		e = errors.Join(file.Sync(), file.Close())
		if e != nil {
			return e
		}
		a.Phase = "releasing"
		if e = saveInstallationRecord(operation, "activation.json", a); e != nil {
			return e
		}
		if e = installationStep(ctx, step, "activation-releasing"); e != nil {
			return e
		}
		// Keep the root marker: the installation root must not be mistaken for data/.
		if e = os.Remove(marker); e != nil {
			return e
		}
		if e = syncInstanceDirectory(filepath.Dir(marker)); e != nil {
			return e
		}
		if e = installationStep(ctx, step, "activation-gate-removed"); e != nil {
			return e
		}
		a.Phase = "activated"
		if e = saveInstallationRecord(operation, "activation.json", a); e != nil {
			return e
		}
		result = installationResult(p, "activated")
		return nil
	})
	if err != nil {
		return InstanceInstallationResult{}, errors.Join(err, ctx.Err())
	}
	return result, nil
}

func validBootstrapUser(s string) bool {
	return len(s) <= 100 && strings.TrimSpace(s) == s && s != "" && !strings.ContainsFunc(s, unicode.IsControl)
}

func prepareActivationDatabase(ctx context.Context, operation string, p instancePreparationRecord, options InstanceActivationOptions) (out InstanceFile, err error) {
	scratch := filepath.Join(operation, "activation.db.next")
	for _, suffix := range []string{"", "-journal", "-wal", "-shm"} {
		if err = removePreparationScratch(scratch+suffix, DefaultInstanceValidationLimits().PayloadBytes); err != nil {
			return out, err
		}
	}
	var original InstanceFile
	for _, f := range p.Files {
		if f.Path == "data/gonetik.db" {
			original = f
		}
	}
	if original.Path == "" {
		return out, errors.New("missing database inventory")
	}
	if err = instanceArchiveSpace(operation, original.Size+16<<20); err != nil {
		return out, err
	}
	n, digest, err := copyRecoveryCiphertext(ctx, filepath.Join(p.Target, "data/gonetik.db"), scratch, original.Size)
	if err != nil || n != original.Size || digest != original.SHA256 {
		return out, errors.New("cannot stage activation database")
	}
	db, err := sql.Open("sqlite", sqliteURI(scratch, "mode=rw&_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)"))
	if err != nil {
		return out, err
	}
	db.SetMaxOpenConns(1)
	defer db.Close()
	if _, err = db.ExecContext(ctx, "PRAGMA journal_mode=DELETE"); err != nil {
		return out, err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	at := time.Now().UTC().Format(time.RFC3339Nano)
	if options.BootstrapUser != "" {
		hash, e := passwd.Hash(string(options.BootstrapPassword))
		if e != nil {
			return out, errors.New("cannot hash bootstrap password")
		}
		handle := make([]byte, 16)
		if _, e = rand.Read(handle); e != nil {
			return out, e
		}
		_, e = tx.ExecContext(ctx, `INSERT INTO users(username,password_hash,role,user_handle,session_epoch,created_at,updated_at) VALUES (?,?,'admin',?,1,?,?)`, options.BootstrapUser, hash, handle, at, at)
		if e != nil {
			return out, errors.New("bootstrap account must have a new unique username")
		}
	} else {
		var available bool
		if tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE role='admin' AND disabled=0 AND password_hash!='')`).Scan(&available) != nil || !available {
			return out, errors.New("no enabled administrator; supply an explicit new bootstrap account")
		}
	}
	detail, _ := json.Marshal(struct{ OperationID, SnapshotID, BootstrapUser string }{p.OperationID, p.SnapshotID, options.BootstrapUser})
	if _, err = tx.ExecContext(ctx, `INSERT INTO audit_log(at,actor,action,detail,mutating) VALUES (?,'recovery','instance.recovery_activate',?,1)`, at, string(detail)); err != nil {
		return out, errors.New("cannot record activation provenance")
	}
	if err = tx.Commit(); err != nil {
		return out, err
	}
	var integrity string
	if db.QueryRowContext(ctx, "PRAGMA quick_check").Scan(&integrity) != nil || integrity != "ok" {
		return out, errors.New("activation database integrity failed")
	}
	key, e := readCaptureBytes(filepath.Join(p.Target, "data/master.key"), 32)
	if e != nil {
		return out, e
	}
	defer clear(key)
	box, e := secret.New(key)
	if e != nil {
		return out, e
	}
	if e = (&Reader{db: db, box: box}).verifyPreparedHold(ctx, p.Normalization); e != nil {
		return out, e
	}
	if err = db.Close(); err != nil {
		return out, err
	}
	f, err := os.Open(scratch)
	if err != nil {
		return out, err
	}
	err = errors.Join(f.Sync(), f.Close())
	if err != nil {
		return out, err
	}
	if err = syncInstanceDirectory(operation); err != nil {
		return out, err
	}
	return hashInstanceCaptureFile(ctx, scratch, "data/gonetik.db", DefaultInstanceValidationLimits().PayloadBytes)
}
