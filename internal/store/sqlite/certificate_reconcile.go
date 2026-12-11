package sqlite

import (
	"context"
	"database/sql"

	"github.com/BlackVS/gonetik/internal/blob"
)

// ListUnpublishedCertificateCaptures includes failed tombstones even after a
// deletion intent was acknowledged. Start each new offline sweep at "" so a
// deletion lost across a crash is reconciled again. Page by the last returned ID.
func (s *Store) ListUnpublishedCertificateCaptures(ctx context.Context, after string, limit int) ([]string, error) {
	if after != "" && !certificateHex(after, 32) {
		return nil, ErrCertificateStorage
	}
	if limit < 1 || limit > 1000 {
		limit = 100
	}
	rows, e := s.db.QueryContext(ctx, `SELECT operation_id FROM certificate_captures c WHERE operation_id>? AND state<>'published'
	 AND NOT EXISTS(SELECT 1 FROM certificate_backups b WHERE b.operation_id=c.operation_id) ORDER BY operation_id LIMIT ?`, after, limit)
	if e != nil {
		return nil, ErrCertificateStorage
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) != nil {
			return nil, ErrCertificateStorage
		}
		ids = append(ids, id)
	}
	if rows.Err() != nil {
		return nil, ErrCertificateStorage
	}
	return ids, nil
}

// ReconcileCertificateArtifactOffline requires all writers and key rotation to
// be stopped. It has no remote-cleanup authority. A live device lease refuses
// reconciliation as an extra guard, not as proof that absent/expired writers
// have stopped. Permanent failed capture rows fence publication and ID reuse.
func (s *Store) ReconcileCertificateArtifactOffline(ctx context.Context, id string, blobs *blob.Store) error {
	if blobs == nil {
		return ErrCertificateStorage
	}
	return s.reconcileCertificateArtifactOffline(ctx, id, blobs)
}

type certificateDiscarder interface{ DiscardReserved(string) error }

func (s *Store) reconcileCertificateArtifactOffline(ctx context.Context, id string, blobs certificateDiscarder) error {
	ctx, release, err := s.AcquireArtifacts(ctx, true)
	if err != nil {
		return err
	}
	defer release()
	if !certificateHex(id, 32) {
		return ErrCertificateStorage
	}
	var blobID string
	e := s.certificateTx(ctx, func(tx *sql.Tx) error {
		c, e := readCertificateCapture(ctx, tx, id)
		if e != nil || c.State == "published" || c.Metadata.BlobID != id {
			return ErrCertificateStorage
		}
		var published, live int
		if e = tx.QueryRowContext(ctx, `SELECT count(*) FROM certificate_backups WHERE operation_id=?`, id).Scan(&published); e != nil || published != 0 {
			return ErrCertificateStorage
		}
		if e = tx.QueryRowContext(ctx, `SELECT count(*) FROM device_locks WHERE device_id=? AND expires_at>?`, c.Metadata.Binding.DeviceID, now()).Scan(&live); e != nil || live != 0 {
			return ErrCertificateStorage
		}
		if c.State != "failed" {
			if e = certificateCAS(tx.ExecContext(ctx, `UPDATE certificate_captures SET state='failed',failure_stage='interrupted',revision=revision+1,updated_at=?
			 WHERE operation_id=? AND revision=? AND state IN ('prepared','verified')`, now(), id, c.Revision)); e != nil {
				return e
			}
		}
		if _, e = tx.ExecContext(ctx, `INSERT INTO certificate_blob_deletions(blob_id,queued_at) VALUES (?,?) ON CONFLICT(blob_id) DO NOTHING`, id, now()); e != nil {
			return ErrCertificateStorage
		}
		blobID = id
		return nil
	})
	if e != nil {
		return ErrCertificateStorage
	}
	if e = blobs.DiscardReserved(blobID); e != nil {
		return ErrCertificateStorage
	}
	return s.certificateTx(ctx, func(tx *sql.Tx) error {
		// A failed row cannot transition back to verified or published. Keep
		// that tombstone even after this queue acknowledgement succeeds.
		return certificateCAS(tx.ExecContext(ctx, `DELETE FROM certificate_blob_deletions WHERE blob_id=?
		 AND EXISTS(SELECT 1 FROM certificate_captures c WHERE c.blob_id=? AND c.state='failed')
		 AND NOT EXISTS(SELECT 1 FROM certificate_backups b WHERE b.operation_id=?)`, blobID, blobID, id))
	})
}
