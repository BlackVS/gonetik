package recoveryexport

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"os"
	"path/filepath"

	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

// CustodyLimits bounds ledger rows, directory entries and physical/decoded bytes.
// Records counts operations plus reservations; Entries includes directories.
type CustodyLimits struct {
	Records, Entries, FileBytes, StoredBytes, DecodedBytes int64
}

// CustodyReport describes file custody, not catalog semantics or recoverability.
// UnverifiedFiles are reserved writes, which may contain incomplete ciphertext.
type CustodyReport struct {
	Operations          int64 `json:"operations"`
	Reservations        int64 `json:"reservations"`
	StagedFiles         int64 `json:"staged_files"`
	RemovedFiles        int64 `json:"removed_files"`
	VerifiedFiles       int64 `json:"verified_files"`
	UnverifiedFiles     int64 `json:"unverified_files"`
	MissingCleanupFiles int64 `json:"missing_cleanup_files"`
	StoredBytes         int64 `json:"stored_bytes"`
	DecodedBytes        int64 `json:"decoded_bytes"`
}

// VerifyRecoveryFiles checks the portable recovery blob tree without modifying
// reservations or completing interrupted cleanup. The caller fences the copy.
// A successful report may contain interrupted custody, never permission to use it.
func (r *Reader) VerifyRecoveryFiles(ctx context.Context, limits CustodyLimits) (report CustodyReport, err error) {
	defer func() {
		if err != nil {
			report = CustodyReport{}
			err = errors.Join(errors.New("cannot validate recovery file custody"), ctx.Err())
		}
	}()
	if limits.Records <= 0 || limits.Entries <= 0 || limits.FileBytes <= 0 || limits.StoredBytes <= 0 || limits.DecodedBytes <= 0 {
		return report, errors.New("invalid limits")
	}
	if err = ctx.Err(); err != nil {
		return report, err
	}
	if err = checkSidecars(r.dir); err != nil {
		return report, err
	}
	tx, err := r.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return report, err
	}
	defer tx.Rollback()
	if err = sqlite.CheckRecoverySchema(ctx, tx); err != nil {
		return report, err
	}
	if err = checkCustodyLedger(ctx, tx, limits.Records, &report); err != nil {
		return report, err
	}
	root := filepath.Join(r.dir, "recovery")
	if err = walkRecoveryCustody(ctx, tx, root, limits, &report); err != nil {
		return report, err
	}
	reader, err := blob.OpenReadOnly(filepath.Join(root, "blobs"), r.box)
	if err != nil {
		return report, err
	}
	var visited int64
	for after := ""; ; {
		var id, state, ownerState string
		var size sql.NullInt64
		var digest sql.NullString
		err = tx.QueryRowContext(ctx, `SELECT f.blob_id,f.state,o.state,f.bytes,f.sha256 FROM recovery_files f JOIN recovery_operations o ON o.id=f.operation_id WHERE f.blob_id>? ORDER BY f.blob_id LIMIT 1`, after).Scan(&id, &state, &ownerState, &size, &digest)
		if errors.Is(err, sql.ErrNoRows) {
			err = nil
			break
		}
		if err != nil || !instanceHex(id, 32) || visited >= report.Reservations {
			return report, errors.New("invalid custody enumeration")
		}
		visited++
		after = id
		if state != "staged" {
			continue
		}
		path := filepath.Join(root, "blobs", id[:2], id+".age")
		_, err = os.Lstat(path)
		if os.IsNotExist(err) && (ownerState == "cleaning" || ownerState == "deleting") {
			report.MissingCleanupFiles++
			continue
		}
		if err != nil || size.Int64 > limits.DecodedBytes-report.DecodedBytes {
			return report, errors.New("missing payload or decoded limit")
		}
		if err = verifyCustodyPayload(ctx, reader, path, size.Int64, digest.String); err != nil {
			return report, err
		}
		report.VerifiedFiles++
		report.DecodedBytes += size.Int64
	}
	if visited != report.Reservations || ctx.Err() != nil {
		return report, errors.New("incomplete custody enumeration")
	}
	err = tx.Commit()
	return report, err
}

// Validate before materializing scalar fields, including databases whose CHECK
// constraints were bypassed. No unbounded catalog JSON is read by this component.
func checkCustodyLedger(ctx context.Context, tx *sql.Tx, max int64, report *CustodyReport) error {
	var namespace string
	var count int64
	if tx.QueryRowContext(ctx, `SELECT count(*) FROM recovery_namespace`).Scan(&count) != nil || count != 1 ||
		tx.QueryRowContext(ctx, `SELECT CASE WHEN length(CAST(id AS BLOB))=32 THEN id END FROM recovery_namespace WHERE singleton=1`).Scan(&namespace) != nil || !instanceHex(namespace, 32) {
		return errors.New("invalid namespace")
	}
	if tx.QueryRowContext(ctx, `SELECT count(*) FROM recovery_operations`).Scan(&report.Operations) != nil || report.Operations > max ||
		tx.QueryRowContext(ctx, `SELECT count(*) FROM recovery_files`).Scan(&report.Reservations) != nil || report.Reservations > max-report.Operations {
		return errors.New("record limit")
	}
	queries := []string{
		`SELECT EXISTS(SELECT 1 FROM recovery_operations WHERE typeof(id)<>'text' OR length(CAST(id AS BLOB))<>32 OR id GLOB '*[^0-9a-f]*' OR typeof(revision)<>'integer' OR revision<1 OR typeof(protected)<>'integer' OR protected NOT IN (0,1) OR state NOT IN ('preparing','prepared','committed','cleaning','deleting','failed','cancelled','deleted') OR
		 (state IN ('preparing','prepared','committed') AND cleanup_outcome<>'') OR
		 (state='cleaning' AND cleanup_outcome NOT IN ('failed','cancelled')) OR
		 (state IN ('deleting','deleted') AND (cleanup_outcome<>'deleted' OR protected<>0)) OR
		 (state IN ('failed','cancelled','deleted') AND cleanup_outcome<>state))`,
		`SELECT EXISTS(SELECT 1 FROM recovery_operations WHERE
		 (intent_digest IS NULL AND (generation IS NOT NULL OR archive_digest IS NOT NULL OR archive_bytes IS NOT NULL OR preview_digest IS NOT NULL OR state IN ('prepared','committed','deleting','deleted'))) OR
		 (intent_digest IS NOT NULL AND (length(CAST(intent_digest AS BLOB))<>64 OR intent_digest GLOB '*[^0-9a-f]*' OR typeof(generation)<>'integer' OR generation<1 OR typeof(archive_bytes)<>'integer' OR archive_bytes NOT BETWEEN 1 AND 9663676416 OR archive_digest IS NULL OR length(CAST(archive_digest AS BLOB))<>64 OR archive_digest GLOB '*[^0-9a-f]*' OR preview_digest IS NULL OR length(CAST(preview_digest AS BLOB))<>64 OR preview_digest GLOB '*[^0-9a-f]*')) OR
		 (state='preparing' AND intent_digest IS NOT NULL))`,
		`SELECT EXISTS(SELECT 1 FROM recovery_files f LEFT JOIN recovery_operations o ON o.id=f.operation_id WHERE o.id IS NULL OR typeof(f.blob_id)<>'text' OR length(CAST(f.blob_id AS BLOB))<>32 OR f.blob_id GLOB '*[^0-9a-f]*' OR f.state NOT IN ('reserved','staged','removed') OR
		 (f.bytes IS NULL)<>(f.sha256 IS NULL) OR (f.bytes IS NOT NULL AND (typeof(f.bytes)<>'integer' OR f.bytes NOT BETWEEN 0 AND 268435456 OR length(CAST(f.sha256 AS BLOB))<>64 OR f.sha256 GLOB '*[^0-9a-f]*')) OR
		 (f.state='reserved' AND (f.bytes IS NOT NULL OR o.state NOT IN ('preparing','cleaning'))) OR
		 (f.state='staged' AND (f.bytes IS NULL OR o.state IN ('failed','cancelled','deleted'))) OR
		 (f.state='removed' AND o.state NOT IN ('cleaning','deleting','failed','cancelled','deleted')))`,
		`SELECT EXISTS(SELECT 1 FROM recovery_operations o WHERE state IN ('prepared','committed') AND NOT EXISTS(SELECT 1 FROM recovery_files f WHERE f.operation_id=o.id))`,
		`SELECT EXISTS(SELECT 1 FROM recovery_files GROUP BY operation_id HAVING count(*)>4096 OR sum(bytes)>8589934592)`,
	}
	for _, query := range queries {
		var invalid bool
		if tx.QueryRowContext(ctx, query).Scan(&invalid) != nil || invalid {
			return errors.New("invalid custody ledger")
		}
	}
	if tx.QueryRowContext(ctx, `SELECT count(*) FROM recovery_files WHERE state='staged'`).Scan(&report.StagedFiles) != nil ||
		tx.QueryRowContext(ctx, `SELECT count(*) FROM recovery_files WHERE state='removed'`).Scan(&report.RemovedFiles) != nil {
		return errors.New("unreadable custody ledger")
	}
	return nil
}

type custodyHash struct {
	hash hash.Hash
	left int64
}

func (w *custodyHash) Write(p []byte) (int, error) {
	if int64(len(p)) > w.left {
		return 0, errors.New("payload exceeds recorded size")
	}
	w.left -= int64(len(p))
	return w.hash.Write(p)
}

func verifyCustodyPayload(ctx context.Context, reader *blob.Reader, path string, size int64, digest string) error {
	if checkPath(path, false) != nil {
		return errors.New("invalid payload path")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	w := &custodyHash{hash: sha256.New(), left: size}
	err = reader.WithContext(ctx).Decrypt(f, w)
	if err != nil || w.left != 0 || hex.EncodeToString(w.hash.Sum(nil)) != digest {
		return errors.New("invalid staged payload")
	}
	return nil
}

// Read directory entries incrementally; WalkDir/ReadDir(path) materialize a
// complete directory before the caller can enforce its entry budget.
func walkRecoveryCustody(ctx context.Context, tx *sql.Tx, root string, limits CustodyLimits, report *CustodyReport) error {
	remaining := limits.Entries
	var walk func(string, int) error
	walk = func(path string, depth int) error {
		if checkPath(path, true) != nil {
			return errors.New("invalid custody directory")
		}
		dir, err := os.Open(path)
		if err != nil {
			return err
		}
		defer dir.Close()
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			entries, err := dir.ReadDir(1)
			if errors.Is(err, io.EOF) {
				return nil
			}
			if err != nil || remaining == 0 {
				return errors.New("custody entry limit or read failure")
			}
			remaining--
			e := entries[0]
			child := filepath.Join(path, e.Name())
			if depth < 2 {
				if (depth == 0 && e.Name() != "blobs") || (depth == 1 && !instanceHex(e.Name(), 2)) || !e.IsDir() {
					return errors.New("unexpected custody directory")
				}
				if err := walk(child, depth+1); err != nil {
					return err
				}
				continue
			}
			name := e.Name()
			if len(name) != 36 && len(name) != 40 {
				return errors.New("invalid custody filename")
			}
			id := name[:32]
			if !instanceHex(id, 32) || filepath.Base(path) != id[:2] || (name[32:] != ".age" && name[32:] != ".age.tmp") || checkPath(child, false) != nil {
				return errors.New("invalid custody file")
			}
			var state string
			if tx.QueryRowContext(ctx, `SELECT state FROM recovery_files WHERE blob_id=?`, id).Scan(&state) != nil || state == "removed" || (state == "staged" && name[32:] != ".age") {
				return errors.New("unexpected custody file ownership")
			}
			info, err := e.Info()
			if err != nil || info.Size() < 0 || info.Size() > limits.FileBytes || info.Size() > limits.StoredBytes-report.StoredBytes {
				return errors.New("custody ciphertext limit")
			}
			report.StoredBytes += info.Size()
			if state == "reserved" {
				report.UnverifiedFiles++
			}
		}
	}
	if _, err := os.Lstat(root); os.IsNotExist(err) {
		return nil
	}
	return walk(root, 0)
}
