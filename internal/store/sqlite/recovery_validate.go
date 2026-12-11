package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"reflect"

	"github.com/BlackVS/gonetik/internal/secret"
)

// RecoveryCatalogLimits bounds all retained metadata before decoding it.
type RecoveryCatalogLimits struct{ Records, MetadataBytes int64 }

type RecoveryCatalogReport struct {
	Catalogs             int64 `json:"catalogs"`
	Devices              int64 `json:"devices"`
	Artifacts            int64 `json:"artifacts"`
	Secrets              int64 `json:"secrets"`
	Sources              int64 `json:"sources"`
	LedgerOnlyOperations int64 `json:"ledger_only_operations"`
}

// VerifyRecoveryCatalogs reads an already fenced transaction. It neither opens
// a live Store nor repairs state. Physical file verification is a separate check.
func VerifyRecoveryCatalogs(ctx context.Context, tx *sql.Tx, box *secret.Box, limits RecoveryCatalogLimits) (report RecoveryCatalogReport, err error) {
	defer func() {
		if err != nil {
			report = RecoveryCatalogReport{}
			err = errors.Join(ErrRecoveryIntegrity, ctx.Err())
		}
	}()
	if tx == nil || box == nil || limits.Records <= 0 || limits.MetadataBytes <= 0 {
		return report, ErrRecoveryIntegrity
	}
	var records, total, catalogs int64
	for _, table := range []struct {
		name, column string
		maximum      int64
	}{
		{"recovery_operations", "id", 32}, {"recovery_catalog", "metadata", 16 << 20},
		{"recovery_devices", "metadata", 65536}, {"recovery_artifacts", "metadata", 1 << 20},
		{"recovery_sources", "metadata", 16384}, {"recovery_secrets", "sealed", 8192},
		{"recovery_associations", "instance_id", 32},
	} {
		// Identifiers come only from the fixed table above. BLOB length counts
		// bytes even for multibyte JSON strings stored as SQLite TEXT.
		var count, size, maximum int64
		q := `SELECT count(*),coalesce(sum(length(CAST(` + table.column + ` AS BLOB))),0),coalesce(max(length(CAST(` + table.column + ` AS BLOB))),0) FROM ` + table.name
		if tx.QueryRowContext(ctx, q).Scan(&count, &size, &maximum) != nil || count > limits.Records-records || size > limits.MetadataBytes-total || maximum > table.maximum {
			return report, ErrRecoveryIntegrity
		}
		records += count
		total += size
		if table.name == "recovery_catalog" {
			catalogs = count
		}
	}
	// Bound projected identity fields as well as JSON, before scanning them into
	// Go strings. Do not rely on constraints having been enabled by old writers.
	for _, query := range []string{
		`SELECT EXISTS(SELECT 1 FROM recovery_catalog WHERE typeof(operation_id)!='text' OR length(CAST(operation_id AS BLOB))!=32)`,
		`SELECT EXISTS(SELECT 1 FROM recovery_operations WHERE length(CAST(archive_digest AS BLOB))>64 OR length(CAST(preview_digest AS BLOB))>64 OR length(CAST(intent_digest AS BLOB))>64 OR length(CAST(state AS BLOB))>16)`,
		`SELECT EXISTS(SELECT 1 FROM recovery_devices WHERE length(CAST(instance_id AS BLOB))!=32)`,
		`SELECT EXISTS(SELECT 1 FROM recovery_artifacts WHERE length(CAST(device_id AS BLOB))!=32 OR length(CAST(blob_id AS BLOB))!=32 OR length(CAST(member AS BLOB))>1024 OR length(CAST(kind AS BLOB))>16)`,
		`SELECT EXISTS(SELECT 1 FROM recovery_associations WHERE length(CAST(updated_at AS BLOB))>128)`,
		`SELECT EXISTS(SELECT 1 FROM recovery_sources WHERE length(CAST(source_digest AS BLOB))!=64)`,
		`SELECT EXISTS(SELECT 1 FROM recovery_sources GROUP BY operation_id HAVING count(*)>100)`,
	} {
		var invalid bool
		if tx.QueryRowContext(ctx, query).Scan(&invalid) != nil || invalid {
			return report, ErrRecoveryIntegrity
		}
	}
	var namespace string
	if tx.QueryRowContext(ctx, `SELECT id FROM recovery_namespace WHERE singleton=1`).Scan(&namespace) != nil || !certificateHex(namespace, 32) {
		return report, ErrRecoveryIntegrity
	}
	// Foreign-key checks also catch detached rows in historical databases written
	// with enforcement disabled. A deleted live association target may be NULL.
	rows, e := tx.QueryContext(ctx, `PRAGMA foreign_key_check`)
	if e != nil {
		return report, e
	}
	bad := rows.Next()
	e = errors.Join(rows.Err(), rows.Close())
	if bad || e != nil {
		return report, ErrRecoveryIntegrity
	}
	for after := ""; ; {
		var id, raw, state, archive, preview, intent string
		var format int
		var archiveBytes int64
		e = tx.QueryRowContext(ctx, `SELECT c.operation_id,c.format,c.metadata,o.state,o.archive_digest,o.archive_bytes,o.preview_digest,o.intent_digest FROM recovery_catalog c JOIN recovery_operations o ON o.id=c.operation_id WHERE c.operation_id>? ORDER BY c.operation_id LIMIT 1`, after).Scan(&id, &format, &raw, &state, &archive, &archiveBytes, &preview, &intent)
		if errors.Is(e, sql.ErrNoRows) {
			break
		}
		if e != nil || !certificateHex(id, 32) || report.Catalogs >= limits.Records || (state != "prepared" && state != "committed" && state != "cleaning" && state != "deleting") {
			return report, ErrRecoveryIntegrity
		}
		after = id
		var c RecoveryCatalog
		if decodeRecoveryMetadata([]byte(raw), &c) != nil || validateRecoveryCatalog(c) != nil || format != c.Format {
			return report, ErrRecoveryIntegrity
		}
		// RawMessage preserves the original field set (older catalogs predate
		// Preparation), rather than hashing added zero-value fields on replay.
		if recoveryDigest([]any{"recovery-preview-v1", namespace, id, archive, archiveBytes, json.RawMessage(raw)}) != preview {
			return report, ErrRecoveryIntegrity
		}
		devices := map[string]RecoveryDevice{}
		for _, d := range c.Devices {
			devices[d.ID] = d
		}
		parts := []any{"recovery-intent-v1", archive}
		for _, a := range c.Artifacts {
			d := devices[a.DeviceID]
			parts = append(parts, []any{a.Member, d.OriginalID, d.InstanceID, d.Association})
		}
		if recoveryDigest(parts) != intent {
			return report, ErrRecoveryIntegrity
		}
		if e = verifyCatalogRows(ctx, tx, box, id, archive, state, c, &report); e != nil {
			return report, e
		}
		report.Catalogs++
	}
	if report.Catalogs != catalogs {
		return report, ErrRecoveryIntegrity
	}
	// Metadata is inserted atomically with its catalog and removed atomically
	// at terminal cleanup. Sources and ledger tombstones intentionally survive.
	var invalid bool
	if tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM recovery_devices d LEFT JOIN recovery_catalog c ON c.operation_id=d.operation_id WHERE c.operation_id IS NULL) OR EXISTS(SELECT 1 FROM recovery_artifacts a LEFT JOIN recovery_catalog c ON c.operation_id=a.operation_id WHERE c.operation_id IS NULL)`).Scan(&invalid) != nil || invalid {
		return report, ErrRecoveryIntegrity
	}
	if tx.QueryRowContext(ctx, `SELECT count(*) FROM recovery_operations o LEFT JOIN recovery_catalog c ON c.operation_id=o.id WHERE c.operation_id IS NULL AND o.state IN ('prepared','committed','deleting')`).Scan(&report.LedgerOnlyOperations) != nil {
		return report, ErrRecoveryIntegrity
	}
	if e = verifyRecoverySources(ctx, tx, limits.Records, &report); e != nil {
		return report, e
	}
	return report, ctx.Err()
}

func verifyCatalogRows(ctx context.Context, tx *sql.Tx, box *secret.Box, id, archive, state string, c RecoveryCatalog, report *RecoveryCatalogReport) error {
	var count int
	for _, item := range []struct {
		table string
		want  int
	}{{"recovery_devices", len(c.Devices)}, {"recovery_artifacts", len(c.Artifacts)}} {
		if tx.QueryRowContext(ctx, `SELECT count(*) FROM `+item.table+` WHERE operation_id=?`, id).Scan(&count) != nil || count != item.want {
			return ErrRecoveryIntegrity
		}
	}
	for _, d := range c.Devices {
		var original int64
		var instance, raw string
		var decoded RecoveryDevice
		if tx.QueryRowContext(ctx, `SELECT original_id,instance_id,metadata FROM recovery_devices WHERE operation_id=? AND id=?`, id, d.ID).Scan(&original, &instance, &raw) != nil || original != d.OriginalID || instance != d.InstanceID || decodeRecoveryMetadata([]byte(raw), &decoded) != nil || !reflect.DeepEqual(decoded, d) {
			return ErrRecoveryIntegrity
		}
		var live sql.NullInt64
		var revision int64
		var updated string
		err := tx.QueryRowContext(ctx, `SELECT device_id,instance_id,revision,updated_at FROM recovery_associations WHERE recovery_device_id=?`, d.ID).Scan(&live, &instance, &revision, &updated)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return ErrRecoveryIntegrity
		}
		if err == nil && ((state != "committed" && state != "deleting") || revision <= 0 || !recoveryText(updated, 128) || updated == "" || (live.Valid && (live.Int64 <= 0 || !certificateHex(instance, 32))) || (!live.Valid && instance != "" && !certificateHex(instance, 32))) {
			return ErrRecoveryIntegrity
		}
		report.Devices++
	}
	for _, a := range c.Artifacts {
		var device, member, kind, blob, raw, fileState, digest string
		var size int64
		var decoded RecoveryArtifact
		if tx.QueryRowContext(ctx, `SELECT a.device_id,a.member,a.kind,a.blob_id,a.metadata,f.state,f.bytes,f.sha256 FROM recovery_artifacts a JOIN recovery_files f ON f.blob_id=a.blob_id AND f.operation_id=a.operation_id WHERE a.operation_id=? AND a.id=?`, id, a.ID).Scan(&device, &member, &kind, &blob, &raw, &fileState, &size, &digest) != nil || device != a.DeviceID || member != a.Member || kind != a.Kind || blob != a.BlobID || size != a.Bytes || digest != a.SHA256 || decodeRecoveryMetadata([]byte(raw), &decoded) != nil || !reflect.DeepEqual(decoded, a) {
			return ErrRecoveryIntegrity
		}
		if fileState != "staged" && !((state == "cleaning" || state == "deleting") && fileState == "removed") {
			return ErrRecoveryIntegrity
		}
		if tx.QueryRowContext(ctx, `SELECT count(*) FROM recovery_secrets WHERE artifact_id=?`, a.ID).Scan(&count) != nil {
			return ErrRecoveryIntegrity
		}
		secretKind := recoverySecretKind(a.Kind)
		if secretKind == "" {
			if count != 0 {
				return ErrRecoveryIntegrity
			}
		} else {
			var sealed []byte
			if count != 1 || tx.QueryRowContext(ctx, `SELECT sealed FROM recovery_secrets WHERE artifact_id=? AND kind=?`, a.ID, secretKind).Scan(&sealed) != nil {
				return ErrRecoveryIntegrity
			}
			plain, err := box.Open(sealed, secret.RecoveryAAD(id, a.ID, secretKind, archive, a.Member))
			valid := err == nil && len(plain) <= 4096 && (a.Kind != "binary" || len(plain) > 0)
			clear(plain)
			if !valid {
				return ErrRecoveryIntegrity
			}
			report.Secrets++
		}
		report.Artifacts++
	}
	for _, source := range c.Sources {
		raw, _ := recoveryJSON(source, 16384)
		var found bool
		if tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM recovery_sources WHERE operation_id=? AND source_digest=? AND metadata=?)`, id, recoveryDigest(source), raw).Scan(&found) != nil || !found {
			return ErrRecoveryIntegrity
		}
	}
	return ctx.Err()
}

func verifyRecoverySources(ctx context.Context, tx *sql.Tx, limit int64, report *RecoveryCatalogReport) error {
	rows, err := tx.QueryContext(ctx, `SELECT s.source_digest,s.metadata FROM recovery_sources s ORDER BY s.operation_id,s.source_digest`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var digest, raw string
		var source RecoverySource
		if report.Sources >= limit || rows.Scan(&digest, &raw) != nil || decodeRecoveryMetadata([]byte(raw), &source) != nil || !validateRecoverySource(source) || recoveryDigest(source) != digest {
			return ErrRecoveryIntegrity
		}
		report.Sources++
	}
	return rows.Err()
}

// Reject excessive nesting, array growth and duplicate fields before allocating
// typed slices. Each JSON value requires at least one byte, so the SQL byte
// budget also bounds node work without rejecting writer-admitted digest arrays.
func decodeRecoveryMetadata(raw []byte, target any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var walk func(int) error
	walk = func(depth int) error {
		if depth > 32 {
			return ErrRecoveryIntegrity
		}
		t, err := d.Token()
		if err != nil {
			return ErrRecoveryIntegrity
		}
		if delim, ok := t.(json.Delim); ok {
			if delim != '{' && delim != '[' {
				return ErrRecoveryIntegrity
			}
			seen := map[string]bool{}
			count := 0
			for d.More() {
				count++
				if count > 4096 {
					return ErrRecoveryIntegrity
				}
				if delim == '{' {
					key, e := d.Token()
					name, ok := key.(string)
					if e != nil || !ok || seen[name] {
						return ErrRecoveryIntegrity
					}
					seen[name] = true
				}
				if err := walk(depth + 1); err != nil {
					return err
				}
			}
			if _, err = d.Token(); err != nil {
				return ErrRecoveryIntegrity
			}
		}
		return nil
	}
	if walk(0) != nil {
		return ErrRecoveryIntegrity
	}
	if _, err := d.Token(); err != io.EOF {
		return ErrRecoveryIntegrity
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(target) != nil {
		return ErrRecoveryIntegrity
	}
	return nil
}
