package recoveryexport

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/BlackVS/gonetik/internal/fsperm"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/stateaccess"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

type InstanceCaptureCheck struct {
	Format           string                        `json:"format"`
	Version          int                           `json:"version"`
	Scope            string                        `json:"scope"`
	SchemaVersion    string                        `json:"schema_version"`
	ServiceNamespace string                        `json:"service_namespace"`
	SigningKey       InstanceSigningPublicDocument `json:"signing_key"`
	PendingChecks    []string                      `json:"pending_checks"`
}

// CheckInstanceCapture checks the stopped state's core prerequisites under the
// same exclusive ownership the capture process will need. The trusted host
// operator must fence external writers and path changes during the operation.
// The state lock and SQLite WAL coordination files can be created if absent.
func CheckInstanceCapture(ctx context.Context, directory string) (result InstanceCaptureCheck, err error) {
	return inspectInstanceCapture(ctx, directory, nil)
}

func inspectInstanceCapture(ctx context.Context, directory string, inspect func(*sql.Tx, string, InstanceCaptureCheck) error) (result InstanceCaptureCheck, err error) {
	defer func() {
		if err != nil {
			err = errors.Join(err, ctx.Err())
		}
	}()
	if runtime.GOOS != "linux" {
		return result, errors.New("whole-service capture currently requires the Linux storage profile")
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if strings.TrimSpace(directory) == "" {
		return result, errors.New("an existing instance data directory is required")
	}
	dir, err := filepath.Abs(directory)
	if err != nil || checkPath(dir, true) != nil {
		return result, errors.New("instance data directory must exist without symbolic links")
	}
	for _, name := range []string{"gonetik.db", "master.key"} {
		if err = checkInstanceCaptureFile(filepath.Join(dir, name)); err != nil {
			return result, fmt.Errorf("%s must be an existing regular file with one link", name)
		}
	}
	lock := filepath.Join(dir, ".gonetik-state.lock")
	if _, err = os.Lstat(lock); !os.IsNotExist(err) && checkInstanceCaptureFile(lock) != nil {
		return result, errors.New("invalid instance state coordination file")
	}
	owner, err := stateaccess.Open(ctx, dir, true)
	if err != nil {
		return result, fmt.Errorf("exclusive instance ownership unavailable (%w). Stop other Gonetik processes before capture check", err)
	}
	defer func() { err = errors.Join(err, owner.Close()) }()
	if _, err = os.Lstat(filepath.Join(dir, "master.key.rotating")); !os.IsNotExist(err) {
		return result, errors.New("key rotation is unfinished or unreadable. Complete rotation before capture")
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		name := filepath.Join(dir, "gonetik.db"+suffix)
		if _, err = os.Lstat(name); !os.IsNotExist(err) && checkInstanceCaptureFile(name) != nil {
			return result, errors.New("database sidecar must be a regular file with one link")
		}
	}
	key, err := os.Open(filepath.Join(dir, "master.key"))
	if err != nil {
		return result, errors.New("cannot read the existing instance master key")
	}
	privateErr := fsperm.CheckPrivateFile(key)
	material, readErr := io.ReadAll(io.LimitReader(key, 33))
	closeErr := key.Close()
	defer clear(material)
	if privateErr != nil || readErr != nil || closeErr != nil || len(material) != 32 {
		return result, errors.New("instance master key must be a private readable 32-byte file")
	}
	box, err := secret.New(material)
	if err != nil {
		return result, errors.New("invalid existing instance master key")
	}
	db, err := sql.Open("sqlite", sqliteURI(filepath.Join(dir, "gonetik.db"), "mode=ro&_pragma=busy_timeout(5000)"))
	if err != nil {
		return result, errors.New("cannot open the existing instance database read-only")
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	db.SetMaxOpenConns(1)
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return result, errors.New("cannot read the existing instance database")
	}
	defer tx.Rollback()
	if err = sqlite.CheckRecoverySchema(ctx, tx); err != nil {
		return result, errors.New("instance database migration history differs or is unreadable. Inspect the database and use the matching executable")
	}
	if err = tx.QueryRowContext(ctx, "SELECT max(version) FROM schema_migrations").Scan(&result.SchemaVersion); err != nil {
		return InstanceCaptureCheck{}, errors.New("cannot read instance schema version")
	}
	if err = tx.QueryRowContext(ctx, "SELECT id FROM recovery_namespace WHERE singleton=1 AND length(id)=32").Scan(&result.ServiceNamespace); err != nil || !instanceHex(result.ServiceNamespace, 32) {
		return InstanceCaptureCheck{}, errors.New("invalid existing instance recovery namespace")
	}
	var sealed []byte
	if err = tx.QueryRowContext(ctx, "SELECT sealed_seed FROM instance_signing_key WHERE id=1 AND length(sealed_seed)<=4096").Scan(&sealed); err != nil {
		return InstanceCaptureCheck{}, errors.New("instance signing identity is missing or unreadable. Inspect it before capture")
	}
	public, err := sqlite.InstanceSigningPublicKeyFromSealed(box, sealed)
	if err != nil {
		return InstanceCaptureCheck{}, errors.New("instance signing identity does not authenticate with the existing master key")
	}
	result.SigningKey, err = NewInstanceSigningPublicDocument(public)
	if err != nil {
		return InstanceCaptureCheck{}, err
	}
	if err = ctx.Err(); err != nil {
		return InstanceCaptureCheck{}, err
	}
	result.Format, result.Version, result.Scope = "gonetik-instance-capture-check", 1, "state-prerequisites"
	result.PendingChecks = []string{"payload-and-deployment-inventory", "standalone-sqlite-snapshots", "encrypted-archive-verification"}
	if inspect != nil {
		if err = inspect(tx, dir, result); err != nil {
			return InstanceCaptureCheck{}, err
		}
	}
	return result, nil
}

func checkInstanceCaptureFile(name string) error {
	if err := checkPath(name, false); err != nil {
		return err
	}
	info, err := os.Lstat(name)
	if err != nil || !instanceSingleLink(info) {
		return errors.New("invalid capture file link count")
	}
	return nil
}
