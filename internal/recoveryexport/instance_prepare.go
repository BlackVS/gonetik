package recoveryexport

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"

	"github.com/BlackVS/gonetik/internal/config"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/stateaccess"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/go-viper/mapstructure/v2"
)

type InstancePreparationResult struct {
	OperationID      string                      `json:"operation_id"`
	SnapshotID       string                      `json:"snapshot_id"`
	Target           string                      `json:"target"`
	WorkingDirectory string                      `json:"working_directory"`
	Phase            string                      `json:"phase"`
	Normalization    InstanceNormalizationReport `json:"normalization"`
}

type instancePreparationRecord struct {
	Version       int                         `json:"version"`
	OperationID   string                      `json:"operation_id"`
	SnapshotID    string                      `json:"snapshot_id"`
	Target        string                      `json:"target"`
	Phase         string                      `json:"phase"`
	Files         []InstanceFile              `json:"files"`
	Normalization InstanceNormalizationReport `json:"normalization"`
}

// PrepareInstanceRecovery authenticates original staging on every invocation.
// Only working/ is modified. The final target is recorded, never accessed.
// The caller must fence noncooperating writers throughout this offline operation.
func PrepareInstanceRecovery(ctx context.Context, o InstanceRecoveryStageOptions, target string) (InstancePreparationResult, error) {
	return prepareInstanceRecovery(ctx, o, target, instanceArchiveSpace)
}

func prepareInstanceRecovery(ctx context.Context, o InstanceRecoveryStageOptions, target string, space func(string, int64) error) (result InstancePreparationResult, err error) {
	if o.Archive != "" {
		return result, errors.New("prepare requires existing authenticated staging; omit --archive")
	}
	_, err = stageInstanceRecoveryThen(ctx, o, space, func(operation string, m InstanceManifest, raw []byte) error {
		p, err := PlanInstanceRecoveryLayout(ctx, raw, target)
		if err != nil {
			return err
		}
		if recoveryPathsOverlap(target, operation) {
			return errors.New("final target overlaps the recovery operation")
		}
		root := filepath.Join(operation, "working")
		cfgRaw, err := readCaptureBytes(filepath.Join(operation, "payloads/deployment/config.json"), 1<<20)
		if err != nil {
			return err
		}
		defer clear(cfgRaw)
		cfg, err := decodeRecoveryConfiguration(cfgRaw)
		if err != nil {
			return err
		}
		cfg, err = p.RebaseConfiguration(cfg)
		if err != nil {
			return err
		}
		rebased, err := config.CaptureJSON(cfg)
		if err != nil {
			return err
		}
		defer clear(rebased)
		recordPath := filepath.Join(operation, "preparation.json")
		var r instancePreparationRecord
		if _, err = os.Lstat(recordPath); os.IsNotExist(err) {
			if _, e := os.Lstat(root); !os.IsNotExist(e) {
				return errors.New("unowned working tree; preparation refused")
			}
			var id [16]byte
			if _, err = rand.Read(id[:]); err != nil {
				return err
			}
			r = instancePreparationRecord{Version: 1, OperationID: hex.EncodeToString(id[:]), SnapshotID: m.SnapshotID, Target: target, Phase: "copying", Files: []InstanceFile{}}
			if err = writePreparationRecord(operation, r); err != nil {
				return err
			}
		} else {
			if err != nil {
				return err
			}
			if err = readCaptureJSON(recordPath, 32<<20, &r); err != nil {
				return err
			}
			if r.Version != 1 || !instanceHex(r.OperationID, 32) || r.SnapshotID != m.SnapshotID || r.Target != target || (r.Phase != "copying" && r.Phase != "normalizing" && r.Phase != "prepared") {
				return errors.New("preparation identity, target or phase differs")
			}
		}
		if r.Phase == "prepared" {
			if len(r.Files) != len(p.files)+2 || r.Normalization.OperationID != r.OperationID || r.Normalization.SnapshotID != r.SnapshotID || r.Normalization.Changes == nil {
				return errors.New("incomplete preparation report")
			}
			if _, err = inventoryPreparedTree(ctx, root, p, r.Files, true); err != nil {
				return err
			}
			result = preparationResult(root, r)
			return nil
		}
		if err = ensurePreparationGates(root); err != nil {
			return err
		}
		if _, err = inventoryPreparedTree(ctx, root, p, nil, false); err != nil {
			return err
		}
		if r.Phase == "copying" {
			var total int64
			for _, f := range m.Files {
				total += f.Size
			}
			if err = space(operation, total+1<<20); err != nil {
				return err
			}
			for i, f := range m.Files {
				dest := filepath.Join(root, filepath.FromSlash(p.files[i].Relative))
				if _, e := os.Lstat(dest); e == nil {
					got, e := hashInstanceCaptureFile(ctx, dest, f.Path, f.Size)
					if e != nil || got != f {
						return errors.New("partial working copy differs from authenticated input")
					}
					continue
				} else if !os.IsNotExist(e) {
					return e
				}
				if err = os.MkdirAll(filepath.Dir(dest), 0700); err != nil {
					return err
				}
				tmp := filepath.Join(operation, "preparation-file.next")
				if err = removePreparationScratch(tmp, o.Limits.PayloadBytes); err != nil {
					return err
				}
				n, hash, e := copyRecoveryCiphertext(ctx, filepath.Join(operation, "payloads", filepath.FromSlash(f.Path)), tmp, f.Size)
				if e != nil {
					return e
				}
				if n != f.Size || hash != f.SHA256 {
					return errors.New("source changed during working copy")
				}
				if err = os.Rename(tmp, dest); err != nil {
					return err
				}
				if err = syncInstanceDirectory(filepath.Dir(dest)); err != nil {
					return err
				}
			}
			if err = syncRecoveryTree(ctx, root); err != nil {
				return err
			}
			r.Phase = "normalizing"
			if err = writePreparationRecord(operation, r); err != nil {
				return err
			}
		}
		// Everything except the database and effective configuration stays identical
		// to authenticated staging, including transfer journals and encrypted blobs.
		for i, f := range m.Files {
			if f.Path == "state/database" || f.Path == "deployment/config.json" {
				continue
			}
			got, e := hashInstanceCaptureFile(ctx, filepath.Join(root, filepath.FromSlash(p.files[i].Relative)), f.Path, f.Size)
			if e != nil || got != f {
				return errors.New("working payload differs from authenticated source")
			}
		}
		current, err := readCaptureBytes(filepath.Join(root, "deployment/config.json"), 1<<20)
		if err != nil {
			return err
		}
		matches := bytes.Equal(current, cfgRaw) || bytes.Equal(current, rebased)
		clear(current)
		if !matches {
			return errors.New("working configuration was changed outside preparation")
		}
		r.Normalization, err = normalizePreparedDatabase(ctx, root, p, r, o.Signer, m.SchemaVersion)
		if err != nil {
			return err
		}
		if err = replacePreparationFile(operation, filepath.Join(root, "deployment/config.json"), rebased); err != nil {
			return err
		}
		if err = syncRecoveryTree(ctx, root); err != nil {
			return err
		}
		r.Files, err = inventoryPreparedTree(ctx, root, p, nil, true)
		if err != nil {
			return err
		}
		r.Phase = "prepared"
		if err = writePreparationRecord(operation, r); err != nil {
			return err
		}
		result = preparationResult(root, r)
		return nil
	})
	return result, err
}

func preparationResult(root string, r instancePreparationRecord) InstancePreparationResult {
	return InstancePreparationResult{r.OperationID, r.SnapshotID, r.Target, root, r.Phase, r.Normalization}
}

func decodeRecoveryConfiguration(raw []byte) (config.Config, error) {
	var cfg config.Config
	v, ok := certificateJSONValue(raw)
	if !ok {
		return cfg, errors.New("invalid captured configuration JSON")
	}
	if _, ok = v.(map[string]any); !ok {
		return cfg, errors.New("captured configuration must be an object")
	}
	d, err := mapstructure.NewDecoder(&mapstructure.DecoderConfig{TagName: "koanf", Result: &cfg, ErrorUnused: true})
	if err != nil || d.Decode(v) != nil {
		return config.Config{}, errors.New("unsupported captured configuration")
	}
	round, err := config.CaptureJSON(cfg)
	defer clear(round)
	if err != nil {
		return config.Config{}, err
	}
	got, ok := certificateJSONValue(round)
	if !ok || !reflect.DeepEqual(v, got) {
		return config.Config{}, errors.New("captured configuration does not match this version")
	}
	return cfg, nil
}

func ensurePreparationGates(root string) error {
	for _, dir := range []string{root, filepath.Join(root, "data")} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return err
		}
		if checkPath(dir, true) != nil {
			return errors.New("linked preparation directory")
		}
		marker := filepath.Join(dir, stateaccess.RecoveryMarker)
		if err := writeCaptureFile(marker, []byte("Prepared recovery; publication and activation are required.\n")); err != nil && !os.IsExist(err) {
			return err
		}
		if checkInstanceCaptureFile(marker) != nil {
			return errors.New("invalid preparation gate")
		}
		if err := syncInstanceDirectory(dir); err != nil {
			return err
		}
	}
	return syncInstanceDirectory(filepath.Dir(root))
}

func removePreparationScratch(path string, maximum int64) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || checkInstanceCaptureFile(path) != nil || info.Size() > maximum {
		return errors.New("invalid preparation scratch file")
	}
	return os.Remove(path)
}

func replacePreparationFile(operation, destination string, raw []byte) error {
	tmp := filepath.Join(operation, "preparation-record.next")
	if err := removePreparationScratch(tmp, 32<<20); err != nil {
		return err
	}
	if err := writeCaptureFile(tmp, raw); err != nil {
		return err
	}
	if err := os.Rename(tmp, destination); err != nil {
		return err
	}
	return syncInstanceDirectory(filepath.Dir(destination))
}

func writePreparationRecord(operation string, r instancePreparationRecord) error {
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if len(raw) > 32<<20 {
		return errors.New("preparation report exceeds limit")
	}
	return replacePreparationFile(operation, filepath.Join(operation, "preparation.json"), raw)
}

func normalizePreparedDatabase(ctx context.Context, root string, p InstanceRecoveryLayout, r instancePreparationRecord, signer []byte, schema string) (report InstanceNormalizationReport, err error) {
	key, err := readCaptureBytes(filepath.Join(root, "data/master.key"), 32)
	if err != nil {
		return report, err
	}
	defer clear(key)
	box, err := secret.New(key)
	if err != nil {
		return report, err
	}
	dbPath := filepath.Join(root, "data/gonetik.db")
	if checkInstanceCaptureFile(dbPath) != nil {
		return report, errors.New("invalid derived database")
	}
	db, err := sql.Open("sqlite", sqliteURI(dbPath, "mode=rw&_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)"))
	if err != nil {
		return report, err
	}
	db.SetMaxOpenConns(1)
	defer func() { err = errors.Join(err, db.Close()) }()
	var version string
	if err = db.QueryRowContext(ctx, `SELECT max(version) FROM schema_migrations`).Scan(&version); err != nil || version != schema {
		return report, errors.New("recovered database differs from captured schema version")
	}
	var sealed []byte
	if err = db.QueryRowContext(ctx, `SELECT sealed_seed FROM instance_signing_key WHERE id=1 AND length(sealed_seed)<=4096`).Scan(&sealed); err != nil {
		return report, errors.New("cannot read recovered signing identity")
	}
	public, err := sqlite.InstanceSigningPublicKeyFromSealed(box, sealed)
	if err != nil || !bytes.Equal(public, signer) {
		return report, errors.New("recovered signing identity differs from trusted archive signer")
	}
	if _, err = db.ExecContext(ctx, "PRAGMA journal_mode=DELETE"); err != nil {
		return report, errors.New("cannot select private recovery journal mode")
	}
	report, err = NormalizeInstanceDatabase(ctx, db, box, r.OperationID, r.SnapshotID)
	if err != nil {
		return report, err
	}
	if err = rebasePreparedReceipts(ctx, db, p); err != nil {
		return report, err
	}
	var integrity string
	if err = db.QueryRowContext(ctx, "PRAGMA quick_check").Scan(&integrity); err != nil || integrity != "ok" {
		return report, errors.New("derived database integrity check failed")
	}
	return report, nil
}

func rebasePreparedReceipts(ctx context.Context, db *sql.DB, p InstanceRecoveryLayout) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT run_id FROM external_copies WHERE capture_receipt!=''`)
	if err != nil {
		return errors.New("cannot read recovered capture receipts")
	}
	var receipts []int64
	for rows.Next() {
		var id int64
		if err = rows.Scan(&id); err != nil {
			break
		}
		receipts = append(receipts, id)
		if len(receipts) > 100000 {
			err = errors.New("too many recovered receipts")
			break
		}
	}
	err = errors.Join(err, rows.Err(), rows.Close())
	if err != nil {
		return err
	}
	for _, item := range receipts {
		var operation, raw string
		if err = tx.QueryRowContext(ctx, `SELECT operation_id,CASE WHEN length(capture_receipt)<=65536 THEN capture_receipt ELSE NULL END FROM external_copies WHERE run_id=?`, item).Scan(&operation, &raw); err != nil {
			return errors.New("invalid recovered receipt")
		}
		next, err := p.RebaseCaptureReceipt(operation, []byte(raw))
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE external_copies SET capture_receipt=? WHERE run_id=?`, string(next), item); err != nil {
			return errors.New("cannot rebase recovered receipt")
		}
	}
	return tx.Commit()
}

// The inventory rejects extra paths before opening SQLite. Only its private
// crash-recovery sidecars are allowed during normalization, never at completion.
func inventoryPreparedTree(ctx context.Context, root string, p InstanceRecoveryLayout, want []InstanceFile, complete bool) ([]InstanceFile, error) {
	files := map[string]bool{stateaccess.RecoveryMarker: true, "data/" + stateaccess.RecoveryMarker: true}
	dirs := map[string]bool{".": true, "data": true}
	for _, f := range p.files {
		files[f.Relative] = true
		for d := filepath.Dir(f.Relative); d != "."; d = filepath.Dir(d) {
			dirs[filepath.ToSlash(d)] = true
		}
	}
	if !complete {
		for _, s := range []string{"-journal", "-wal", "-shm"} {
			files["data/gonetik.db"+s] = true
		}
	}
	var observed []InstanceFile
	seen := map[string]bool{}
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Mode().Perm()&0077 != 0 {
			return errors.New("working tree is not private")
		}
		if entry.IsDir() {
			if !dirs[rel] {
				return errors.New("unexpected working directory")
			}
			return nil
		}
		if !files[rel] || checkInstanceCaptureFile(path) != nil {
			return errors.New("unexpected or linked working file")
		}
		seen[rel] = true
		if complete {
			f, e := hashInstanceCaptureFile(ctx, path, rel, DefaultInstanceValidationLimits().PayloadBytes)
			if e != nil {
				return e
			}
			observed = append(observed, f)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if complete {
		for name := range files {
			if !seen[name] {
				return nil, errors.New("working tree is incomplete")
			}
		}
	}
	if want != nil && !reflect.DeepEqual(want, observed) {
		return nil, errors.New("prepared working tree changed")
	}
	return observed, nil
}
