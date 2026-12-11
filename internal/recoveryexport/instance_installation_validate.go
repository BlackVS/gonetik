package recoveryexport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"runtime"

	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/certcontainer"
	"github.com/BlackVS/gonetik/internal/config"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

type InstallationValidationLimits struct{ Records, MetadataBytes, DecodedBytes int64 }

func DefaultInstallationValidationLimits() InstallationValidationLimits {
	return InstallationValidationLimits{Records: 100000, MetadataBytes: 64 << 20, DecodedBytes: 8 << 30}
}

type InstallationValidationReport struct {
	Version                 int                          `json:"version"`
	OperationID             string                       `json:"operation_id"`
	SnapshotID              string                       `json:"snapshot_id"`
	PreparedInventorySHA256 string                       `json:"prepared_inventory_sha256"`
	Phase                   string                       `json:"phase"`
	History                 HistoryReport                `json:"history"`
	Secrets                 SecretReport                 `json:"secrets"`
	RecoveryFiles           CustodyReport                `json:"recovery_files"`
	RecoveryCatalogs        sqlite.RecoveryCatalogReport `json:"recovery_catalogs"`
	Captures                CaptureCustodyReport         `json:"captures"`
	Transfers               TransferCustodyReport        `json:"transfers"`
}

// ValidatePreparedInstallation authenticates the original archive and verifies
// the derived inventory while retaining exclusive operation ownership. It writes
// only its bounded validation report, never the prepared tree or original data.
// The report does not publish, activate, contact devices or verify remote objects.
func ValidatePreparedInstallation(ctx context.Context, o InstanceRecoveryStageOptions, limits InstallationValidationLimits) (InstallationValidationReport, error) {
	return validateInstallationThen(ctx, o, limits, nil)
}

type installationAction func(string, instancePreparationRecord, InstanceRecoveryLayout, InstallationValidationReport) error

func validateInstallationThen(ctx context.Context, o InstanceRecoveryStageOptions, limits InstallationValidationLimits, after installationAction) (report InstallationValidationReport, err error) {
	defer func() {
		if err != nil {
			report = InstallationValidationReport{}
			err = errors.Join(err, ctx.Err())
		}
	}()
	d := DefaultInstallationValidationLimits()
	if limits.Records <= 0 || limits.Records > d.Records || limits.MetadataBytes <= 0 || limits.MetadataBytes > d.MetadataBytes || limits.DecodedBytes <= 0 || limits.DecodedBytes > d.DecodedBytes {
		return report, errors.New("invalid installation validation limits")
	}
	_, err = stageInstanceRecoveryMode(ctx, o, instanceArchiveSpace, func(operation string, m InstanceManifest, raw []byte) error {
		if m.Producer.OS != runtime.GOOS || m.Producer.Arch != runtime.GOARCH {
			return errors.New("prepared producer platform does not match this recovery host")
		}
		var prepared instancePreparationRecord
		if readCaptureJSON(filepath.Join(operation, "preparation.json"), 32<<20, &prepared) != nil || prepared.Version != 1 || prepared.Phase != "prepared" || !instanceHex(prepared.OperationID, 32) || prepared.SnapshotID != m.SnapshotID || prepared.Normalization.OperationID != prepared.OperationID || prepared.Normalization.SnapshotID != m.SnapshotID {
			return errors.New("completed preparation required")
		}
		layout, e := PlanInstanceRecoveryLayout(ctx, raw, prepared.Target)
		if e != nil {
			return e
		}
		if len(prepared.Files) != len(layout.files)+2 || prepared.Normalization.Changes == nil {
			return errors.New("incomplete prepared inventory")
		}
		if recoveryPathsOverlap(operation, prepared.Target) {
			return errors.New("invalid preparation target")
		}
		root := filepath.Join(operation, "working")
		if _, e = inventoryPreparedTree(ctx, root, layout, prepared.Files, true); e != nil {
			return e
		}
		if e = verifyPreparedConfiguration(root, operation, layout); e != nil {
			return e
		}
		key, e := readCaptureBytes(filepath.Join(root, "data/master.key"), 32)
		if e != nil {
			return errors.New("unreadable prepared master key")
		}
		defer clear(key)
		box, e := secret.New(key)
		if e != nil {
			return errors.New("invalid prepared master key")
		}
		dir := filepath.Join(root, "data")
		if e = checkSidecars(dir); e != nil {
			return e
		}
		db, e := sql.Open("sqlite", coldURI(filepath.Join(dir, "gonetik.db")))
		if e != nil {
			return errors.New("cannot read prepared database")
		}
		defer db.Close()
		db.SetMaxOpenConns(1)
		var integrity, schema string
		if db.QueryRowContext(ctx, `PRAGMA quick_check`).Scan(&integrity) != nil || integrity != "ok" || db.QueryRowContext(ctx, `SELECT max(version) FROM schema_migrations`).Scan(&schema) != nil || schema != m.SchemaVersion {
			return errors.New("prepared database integrity or schema differs")
		}
		if e = checkInstallationMetadataBudgets(ctx, db, limits); e != nil {
			return e
		}
		var sealed []byte
		if db.QueryRowContext(ctx, `SELECT CASE WHEN length(sealed_seed)<=4096 THEN sealed_seed ELSE NULL END FROM instance_signing_key WHERE id=1`).Scan(&sealed) != nil {
			return errors.New("missing prepared signer")
		}
		public, e := sqlite.InstanceSigningPublicKeyFromSealed(box, sealed)
		if e != nil || !bytes.Equal(public, o.Signer) {
			return errors.New("prepared signer differs from trusted kit")
		}
		br, e := blob.OpenReadOnly(filepath.Join(dir, "blobs"), box)
		if e != nil {
			return e
		}
		r := &Reader{db: db, dir: dir, box: box, blobs: br, limits: DefaultLimits()}
		r.limits.TotalBytes = limits.DecodedBytes
		if e = r.verifyPreparedHold(ctx, prepared.Normalization); e != nil {
			return e
		}
		report.Version = 1
		report.OperationID = prepared.OperationID
		report.SnapshotID = m.SnapshotID
		report.Phase = "validated_offline"
		inventory, _ := json.Marshal(prepared.Files)
		sum := sha256.Sum256(inventory)
		report.PreparedInventorySHA256 = hex.EncodeToString(sum[:])
		if report.History, e = r.VerifyHistory(ctx, limits.Records, certcontainer.MaxBytes); e != nil {
			return e
		}
		if report.Secrets, e = r.verifySecrets(ctx, SecretLimits{limits.Records, 16 << 20, limits.MetadataBytes}, true); e != nil {
			return e
		}
		if report.RecoveryFiles, e = r.VerifyRecoveryFiles(ctx, CustodyLimits{limits.Records, int64(o.Limits.Files) * 3, 257 << 20, o.Limits.PayloadBytes, limits.DecodedBytes}); e != nil {
			return e
		}
		if report.RecoveryCatalogs, e = r.VerifyRecoveryCatalogs(ctx, sqlite.RecoveryCatalogLimits{Records: limits.Records, MetadataBytes: limits.MetadataBytes}); e != nil {
			return e
		}
		if report.Captures, e = r.VerifyCaptureCustody(ctx, limits.Records, limits.DecodedBytes); e != nil {
			return e
		}
		if report.Transfers, e = r.VerifyTransferCustody(ctx, prepared.Target, limits.Records, o.Limits.PayloadBytes); e != nil {
			return e
		}
		if _, e = inventoryPreparedTree(ctx, root, layout, prepared.Files, true); e != nil {
			return e
		}
		if e = ctx.Err(); e != nil {
			return e
		}
		body, e := json.Marshal(report)
		if e != nil {
			return e
		}
		if e = replacePreparationFile(operation, filepath.Join(operation, "validation.json"), body); e != nil {
			return e
		}
		if after != nil {
			return after(operation, prepared, layout, report)
		}
		return nil
	}, true)
	return report, err
}

func checkInstallationMetadataBudgets(ctx context.Context, db *sql.DB, limits InstallationValidationLimits) error {
	for _, domain := range [][]string{
		{`SELECT count(*),coalesce(sum(length(CAST(source_json AS BLOB))+length(CAST(requirements_json AS BLOB))+coalesce(length(CAST(report_json AS BLOB)),0)+coalesce(length(password_sealed),0)),0) FROM certificate_captures`,
			`SELECT count(*),coalesce(sum(length(CAST(manifest_json AS BLOB))+length(CAST(pinned_host_key AS BLOB))),0) FROM certificate_attempts`,
			`SELECT count(*),coalesce(sum(length(CAST(name AS BLOB))+coalesce(length(CAST(router_id AS BLOB)),0)+coalesce(length(sha256),0)),0) FROM certificate_capture_files`},
		{`SELECT count(*),coalesce(sum(length(CAST(intent AS BLOB))+length(CAST(capture_receipt AS BLOB))+length(CAST(transfer_receipt AS BLOB))),0) FROM external_copies`},
	} {
		var records, size int64
		for _, query := range domain {
			var n, b int64
			if db.QueryRowContext(ctx, query).Scan(&n, &b) != nil || n > limits.Records-records || b > limits.MetadataBytes-size {
				return errors.New("installation metadata exceeds validation budget")
			}
			records += n
			size += b
		}
	}
	return ctx.Err()
}

func verifyPreparedConfiguration(root, operation string, layout InstanceRecoveryLayout) error {
	original, err := readCaptureBytes(filepath.Join(operation, "payloads/deployment/config.json"), 1<<20)
	if err != nil {
		return errors.New("invalid source configuration")
	}
	defer clear(original)
	cfg, err := decodeRecoveryConfiguration(original)
	if err != nil {
		return err
	}
	cfg, err = layout.RebaseConfiguration(cfg)
	if err != nil {
		return err
	}
	want, err := config.CaptureJSON(cfg)
	if err != nil {
		return err
	}
	defer clear(want)
	actual, err := readCaptureBytes(filepath.Join(root, "deployment/config.json"), 1<<20)
	if err != nil {
		return errors.New("invalid prepared configuration")
	}
	defer clear(actual)
	if !bytes.Equal(actual, want) {
		return errors.New("prepared configuration differs from normalization")
	}
	if layout.present["deployment/tls/cert.pem"] {
		cert, e := readCaptureBytes(filepath.Join(root, "deployment/tls/cert.pem"), 1<<20)
		if e != nil {
			return errors.New("invalid retained TLS certificate")
		}
		key, e := readCaptureBytes(filepath.Join(root, "deployment/tls/key.pem"), 1<<20)
		if e != nil {
			return errors.New("invalid retained TLS key")
		}
		defer clear(key)
		if _, e = tls.X509KeyPair(cert, key); e != nil {
			return errors.New("retained TLS key and certificate do not match")
		}
	}
	return nil
}
