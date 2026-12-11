package recoveryexport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/BlackVS/gonetik/internal/certcontainer"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

// HistoryReport describes only published router backups, not the integrity of
// an entire installation. DecodedBytes includes both raw and canonical text.
type HistoryReport struct {
	PlainSnapshots     int64 `json:"plain_snapshots"`
	SensitiveSnapshots int64 `json:"sensitive_snapshots"`
	BinaryBackups      int64 `json:"binary_backups"`
	CertificateBackups int64 `json:"certificate_backups"`
	DecodedBytes       int64 `json:"decoded_bytes"`
}

// VerifyHistory reads every retained version, including detached published
// certificates. The caller must fence writers for the reader's lifetime.
// It changes no files, starts no application services and releases no plaintext.
// A failed check returns a zero report, never evidence of partial success.
func (r *Reader) VerifyHistory(ctx context.Context, maxRecords, certificateBytes int64) (report HistoryReport, err error) {
	defer func() {
		if err != nil {
			report = HistoryReport{}
			err = errors.Join(err, ctx.Err())
		}
	}()
	if maxRecords <= 0 || certificateBytes <= 0 || certificateBytes > certcontainer.MaxBytes {
		return report, errors.New("positive history record and supported certificate byte limits are required")
	}
	if err = ctx.Err(); err != nil {
		return report, err
	}
	if err = checkSidecars(r.dir); err != nil {
		return report, err
	}
	tx, err := r.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return report, errors.New("cannot begin backup history validation")
	}
	defer tx.Rollback()
	if err = sqlite.CheckRecoverySchema(ctx, tx); err != nil {
		return report, err
	}
	rows, err := tx.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return report, errors.New("cannot check backup history references")
	}
	invalid := rows.Next()
	readErr := errors.Join(rows.Err(), rows.Close())
	if invalid || readErr != nil {
		return report, errors.New("invalid backup history references")
	}
	remainingRecords := maxRecords
	for _, table := range []string{"config_snapshots", "binary_backups", "certificate_backups"} {
		var n int64
		if tx.QueryRowContext(ctx, "SELECT count(*) FROM "+table).Scan(&n) != nil || n > remainingRecords {
			return report, errors.New("backup history record limit exceeded or unreadable")
		}
		remainingRecords -= n
	}
	remaining := r.limits.TotalBytes
	if err = r.verifyOrdinaryHistory(ctx, tx, false, &remaining, &report); err != nil {
		return report, err
	}
	if err = r.verifyOrdinaryHistory(ctx, tx, true, &remaining, &report); err != nil {
		return report, err
	}
	for after := ""; ; {
		var id string
		e := tx.QueryRowContext(ctx, `SELECT CASE WHEN length(CAST(operation_id AS BLOB))=32 THEN operation_id ELSE NULL END FROM certificate_backups WHERE operation_id>? ORDER BY operation_id LIMIT 1`, after).Scan(&id)
		if errors.Is(e, sql.ErrNoRows) {
			break
		}
		if e != nil || !instanceHex(id, 32) {
			return report, errors.New("invalid published certificate identity")
		}
		a, e := selectCertificate(ctx, tx, id, certificateBytes)
		if e != nil {
			return report, e
		}
		c, e := r.readCertificate(ctx, tx, a, remaining)
		if e != nil {
			return report, e
		}
		remaining -= int64(len(c.data))
		clear(c.data)
		report.CertificateBackups++
		after = id
	}
	if report.PlainSnapshots+report.SensitiveSnapshots+report.BinaryBackups+report.CertificateBackups != maxRecords-remainingRecords {
		return report, errors.New("backup history contains unenumerated identities")
	}
	if err = ctx.Err(); err != nil {
		return report, err
	}
	if err = tx.Commit(); err != nil {
		return report, errors.New("cannot finish backup history validation")
	}
	report.DecodedBytes = r.limits.TotalBytes - remaining
	return report, nil
}

func (r *Reader) verifyOrdinaryHistory(ctx context.Context, tx *sql.Tx, binary bool, remaining *int64, report *HistoryReport) error {
	table, fields, sensitive := "config_snapshots", "taken_at,checked_at,os_version,canon_sha256", "sensitive"
	if binary {
		table, fields, sensitive = "binary_backups", "taken_at,os_version,blob_id,sha256,backup_password_ref", "0"
	}
	// Bound scalar metadata before selectArtifactID materializes it. Identifiers
	// in these queries are constants above, never caller-supplied SQL.
	sizes := ""
	for _, field := range strings.Split(fields, ",") {
		if sizes != "" {
			sizes += "+"
		}
		sizes += "COALESCE(length(CAST(" + field + " AS BLOB)),0)"
	}
	for after := int64(0); ; {
		var id, device, mode, metadataBytes int64
		err := tx.QueryRowContext(ctx, "SELECT id,device_id,"+sensitive+","+sizes+" FROM "+table+" WHERE id>? ORDER BY id LIMIT 1", after).Scan(&id, &device, &mode, &metadataBytes)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil || device <= 0 || metadataBytes > 4096 || (mode != 0 && mode != 1) {
			return errors.New("invalid backup history metadata")
		}
		kind := Plain
		if binary {
			kind = Binary
		} else if mode == 1 {
			kind = Sensitive
		}
		a, err := r.selectArtifactID(ctx, tx, device, kind, id)
		if err != nil {
			return err
		}
		c, err := r.readContent(ctx, tx, a, *remaining)
		if err != nil {
			return err
		}
		*remaining -= int64(len(c.Data))
		clear(c.Data)
		if !binary {
			if err = r.verifyCanonicalHistory(ctx, tx, a, remaining); err != nil {
				return err
			}
		}
		switch kind {
		case Binary:
			report.BinaryBackups++
		case Sensitive:
			report.SensitiveSnapshots++
		default:
			report.PlainSnapshots++
		}
		after = id
	}
}

func (r *Reader) verifyCanonicalHistory(ctx context.Context, tx *sql.Tx, a selectedArtifact, remaining *int64) error {
	var compressed []byte
	if tx.QueryRowContext(ctx, `SELECT CASE WHEN length(canon_zstd)>0 AND length(canon_zstd)<=? THEN canon_zstd ELSE NULL END FROM config_snapshots WHERE id=?`, r.limits.CompressedTextBytes, a.ID).Scan(&compressed) != nil || len(compressed) == 0 {
		return stage(a.Artifact, "invalid canonical body or byte limit")
	}
	c, err := r.decodeContent(ctx, a, *remaining, nil, bytes.NewReader(compressed), nil)
	if err != nil {
		return err
	}
	defer clear(c.Data)
	h := sha256.Sum256(c.Data)
	if hex.EncodeToString(h[:]) != a.CanonSHA256 {
		return stage(a.Artifact, "canonical checksum mismatch")
	}
	*remaining -= int64(len(c.Data))
	return nil
}
