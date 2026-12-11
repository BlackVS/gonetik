package storageformat

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
)

// ReadOfflineJournal inspects a caller-owned read-only database. It performs no
// remote work, initialization, reconciliation or checkpoint writes. A saved
// verification timestamp is historical evidence, not a fresh S3 verification.
func ReadOfflineJournal(ctx context.Context, db *sql.DB, parent *Record) (Record, error) {
	var result Record
	if db == nil {
		return result, errors.New("missing offline transfer journal")
	}
	var application, count, size int64
	var integrity string
	if db.QueryRowContext(ctx, `PRAGMA quick_check`).Scan(&integrity) != nil || integrity != "ok" {
		return result, errors.New("corrupt offline transfer journal")
	}
	if db.QueryRowContext(ctx, `PRAGMA application_id`).Scan(&application) != nil || application != 1196311379 || db.QueryRowContext(ctx, `SELECT count(*),coalesce(max(length(record)),0) FROM s3_copy`).Scan(&count, &size) != nil || count != 1 || size <= 0 || size > 1<<20 {
		return result, errors.New("invalid offline transfer journal")
	}
	var raw []byte
	if db.QueryRowContext(ctx, `SELECT record FROM s3_copy WHERE id=1`).Scan(&raw) != nil {
		return result, errors.New("unreadable offline transfer journal")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&result) != nil || d.Decode(new(any)) != io.EOF || ValidateOfflineRecord(result) != nil {
		return Record{}, errors.New("invalid offline transfer record")
	}
	if parent != nil {
		if !SameFamily(result.ArchiveFamily, parent.ArchiveFamily) || result.Destination != parent.Destination || result.Key != parent.Key || result.SHA256 != parent.SHA256 || result.Bytes != parent.Bytes || result.MinimumDays != parent.MinimumDays || !result.Multipart || !parent.Multipart || result.Transfer == nil {
			return Record{}, errors.New("multipart journal identity mismatch")
		}
	} else if result.Transfer != nil {
		return Record{}, errors.New("unexpected multipart progress in primary journal")
	}
	return result, ctx.Err()
}

// ValidateOfflineRecord checks stored metadata only. It never contacts a
// destination, checks remote retention or interprets absent upload IDs as aborts.
func ValidateOfflineRecord(r Record) error {
	invalid := errors.New("invalid offline transfer metadata")
	d, err := ValidateDestination(r.Destination)
	hash, e := hex.DecodeString(r.SHA256)
	if err != nil || d != r.Destination || !ValidKey(r.Key, r.ArchiveFamily) || e != nil || len(hash) != 32 || hex.EncodeToString(hash) != r.SHA256 || r.Bytes <= 0 || r.Bytes > MaxArchiveBytes || r.MinimumDays < 1 || r.MinimumDays > 36500 || len(r.Versions) > 10000 {
		return invalid
	}
	seen := map[string]bool{}
	for _, v := range r.Versions {
		if v == "" || v == "null" || len(v) > 4096 || seen[v] {
			return invalid
		}
		seen[v] = true
	}
	if r.VerifiedAt.IsZero() != r.RetainUntil.IsZero() || !r.VerifiedAt.IsZero() && (len(r.Versions) == 0 || !r.RetainUntil.After(r.VerifiedAt)) {
		return invalid
	}
	if t := r.Transfer; t != nil {
		if !r.Multipart || len(t.UploadID) > 4096 || len(t.Parts) > MaxParts || t.UploadID != "" && !t.Started || !t.Initiated.IsZero() && t.UploadID == "" {
			return invalid
		}
		var total int64
		for i, p := range t.Parts {
			h, e := hex.DecodeString(p.SHA256)
			if p.Number != i+1 || p.ETag == "" || len(p.ETag) > 4096 || p.Size <= 0 || p.Size > PartBytes || p.Size > r.Bytes-total || e != nil || len(h) != 32 || hex.EncodeToString(h) != p.SHA256 || t.UploadID == "" {
				return invalid
			}
			total += p.Size
		}
	}
	return nil
}
