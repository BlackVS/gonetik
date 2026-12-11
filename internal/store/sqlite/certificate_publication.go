package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/certcapture"
	"github.com/BlackVS/gonetik/internal/certcontainer"
	"github.com/BlackVS/gonetik/internal/secret"
)

var ErrCertificateStorage = errors.New("certificate artifact storage or verification failed")

// CertificateBackup contains metadata only. A successful verification says
// nothing about trust, service recovery or completeness of a selection set.
type CertificateBackup struct {
	Capture     CertificateCapture
	PublishedAt string
}

type certificateBlobReader interface{ Get(string, io.Writer) error }
type certificateBlobWriter interface {
	certificateBlobReader
	Put(string, io.Reader) (int64, error)
}

func sameCertificateReport(a, b *certcontainer.Report) bool {
	x, ex := json.Marshal(a)
	y, ey := json.Marshal(b)
	return a != nil && b != nil && ex == nil && ey == nil && bytes.Equal(x, y)
}

// PublishCertificate is an internal storage boundary, not a capture entry point.
// The caller must first accept CaptureCertificate's success/source recheck and
// retain its ordinary device lease/heartbeat throughout this operation.
func (j *CertificateJournal) PublishCertificate(ctx context.Context, a *certcapture.Artifact, blobs *blob.Store) (CertificateBackup, error) {
	if blobs == nil {
		return CertificateBackup{}, ErrCertificateStorage
	}
	return j.publishCertificate(ctx, a, blobs)
}

func (j *CertificateJournal) publishCertificate(ctx context.Context, a *certcapture.Artifact, blobs certificateBlobWriter) (out CertificateBackup, err error) {
	ctx, release, err := j.store.AcquireArtifacts(ctx, false)
	if err != nil {
		return out, err
	}
	defer release()
	r, e := a.Reader()
	if e != nil {
		return out, ErrCertificateStorage
	}
	m := a.Metadata()
	if e = j.RecordVerified(ctx, a); e != nil {
		return out, ErrCertificateStorage
	}
	var capture CertificateCapture
	var sealed []byte
	e = j.store.certificateTx(ctx, func(tx *sql.Tx) error {
		if certificateAttemptAllowsPublication(ctx, tx, m.OperationID) != nil {
			return ErrCertificateStorage
		}
		c, e := j.capture(ctx, tx, m.OperationID)
		report := a.Report()
		if e != nil || c.State != "verified" || c.Metadata != m || !sameCertificateReport(c.Report, &report) {
			return ErrCertificateStorage
		}
		if e = tx.QueryRowContext(ctx, `SELECT password_sealed FROM certificate_captures WHERE operation_id=?`, m.OperationID).Scan(&sealed); e != nil {
			return ErrCertificateStorage
		}
		password, e := certificatePassword(c, sealed, j.box)
		clear(password)
		if e != nil {
			return e
		}
		if _, e = tx.ExecContext(ctx, `INSERT INTO certificate_publication_claims(operation_id,claimed_at) VALUES (?,?)`, m.OperationID, now()); e != nil {
			return ErrCertificateStorage
		}
		capture = c
		return nil
	})
	if e != nil {
		return out, ErrCertificateStorage
	}
	// Only the winner of the durable claim owns failure handling. A failed
	// metadata commit can have committed: RecordFailure refuses published rows.
	defer func() {
		if err != nil {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_ = j.RecordFailure(cleanup, m.OperationID, "publication")
		}
	}()
	n, e := blobs.Put(m.BlobID, r)
	if e != nil || n != int64(capture.Report.SizeBytes) {
		return out, ErrCertificateStorage
	}
	if e = verifyCertificateBytes(ctx, capture, sealed, j.box, blobs); e != nil {
		return out, e
	}
	e = j.store.certificateTx(ctx, func(tx *sql.Tx) error {
		c, e := j.capture(ctx, tx, m.OperationID)
		if e != nil || c.State != "verified" || c.Metadata != m || !sameCertificateReport(c.Report, capture.Report) {
			return ErrCertificateStorage
		}
		var current []byte
		if e = tx.QueryRowContext(ctx, `SELECT password_sealed FROM certificate_captures WHERE operation_id=?`, m.OperationID).Scan(&current); e != nil || !bytes.Equal(current, sealed) {
			return ErrCertificateStorage
		}
		return certificateCAS(tx.ExecContext(ctx, `INSERT INTO certificate_backups(operation_id,published_at)
		 SELECT operation_id,? FROM certificate_publication_claims WHERE operation_id=?`, now(), m.OperationID))
	})
	if e != nil {
		return out, ErrCertificateStorage
	}
	// Return only the durable published state, including independent cleanup.
	out, _, e = j.store.certificateBackupSnapshot(ctx, m.OperationID)
	if e != nil {
		return CertificateBackup{}, ErrCertificateStorage
	}
	return out, nil
}

func certificatePassword(c CertificateCapture, sealed []byte, box *secret.Box) ([]byte, error) {
	if box == nil {
		return nil, ErrCertificateStorage
	}
	if c.Metadata.Selection.Mode == certcontainer.PublicOnly {
		if len(sealed) != 0 {
			return nil, ErrCertificateStorage
		}
		return nil, nil
	}
	if c.Metadata.Selection.Mode != certcontainer.PrivateKeyRequired || len(sealed) == 0 {
		return nil, ErrCertificateStorage
	}
	m := c.Metadata
	p, e := box.Open(sealed, secret.CertificateCapturePasswordAAD(m.Binding.DeviceID, m.Binding.InstanceID, m.OperationID))
	if e != nil || len(p) != 64 {
		return nil, ErrCertificateStorage
	}
	return p, nil
}

type certificateBoundedBuffer struct {
	bytes.Buffer
	ctx context.Context
}

func (b *certificateBoundedBuffer) Write(p []byte) (int, error) {
	if b.ctx.Err() != nil || len(p) > certcontainer.MaxBytes-b.Len() {
		return 0, ErrCertificateStorage
	}
	return b.Buffer.Write(p)
}
func verifyCertificateBytes(ctx context.Context, c CertificateCapture, sealed []byte, box *secret.Box, blobs certificateBlobReader) error {
	m := c.Metadata
	if ctx.Err() != nil || !certificateHex(m.OperationID, 32) || m.BlobID != m.OperationID || c.Report == nil {
		return ErrCertificateStorage
	}
	password, e := certificatePassword(c, sealed, box)
	if e != nil {
		return e
	}
	defer clear(password)
	b := &certificateBoundedBuffer{ctx: ctx}
	defer func() { clear(b.Bytes()) }()
	// Expose Write alone; bytes.Buffer.ReadFrom would bypass the bound.
	if e = blobs.Get(m.BlobID, struct{ io.Writer }{b}); e != nil || ctx.Err() != nil {
		return ErrCertificateStorage
	}
	report, e := certcontainer.Verify(b.Bytes(), string(password), m.Selection.SHA256, m.Selection.Mode)
	if e != nil || ctx.Err() != nil || !sameCertificateReport(&report, c.Report) {
		return ErrCertificateStorage
	}
	return nil
}

func (s *Store) certificateBackupSnapshot(ctx context.Context, id string) (CertificateBackup, []byte, error) {
	var out CertificateBackup
	if !certificateHex(id, 32) {
		return out, nil, ErrCertificateStorage
	}
	tx, e := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if e != nil {
		return out, nil, ErrCertificateStorage
	}
	defer tx.Rollback()
	var sealed []byte
	e = tx.QueryRowContext(ctx, `SELECT b.published_at,c.password_sealed FROM certificate_backups b
	 JOIN certificate_captures c ON c.operation_id=b.operation_id WHERE b.operation_id=? AND c.state='published'`, id).Scan(&out.PublishedAt, &sealed)
	if e != nil {
		return CertificateBackup{}, nil, ErrCertificateStorage
	}
	out.Capture, e = readCertificateCapture(ctx, tx, id)
	if e != nil {
		return CertificateBackup{}, nil, ErrCertificateStorage
	}
	roles := []certcapture.Role{certcapture.ArtifactFile}
	if out.Capture.Metadata.ProbeName != "" {
		roles = append(roles, certcapture.Probe)
	}
	for _, role := range roles {
		f, e := readCertificateFile(ctx, tx, id, role)
		if e != nil {
			return CertificateBackup{}, nil, ErrCertificateStorage
		}
		if role == certcapture.ArtifactFile && (f.Receipt == nil || out.Capture.Report == nil || f.Receipt.SHA256 != out.Capture.Report.SHA256 || f.Receipt.Size != int64(out.Capture.Report.SizeBytes)) {
			return CertificateBackup{}, nil, ErrCertificateStorage
		}
		out.Capture.Files = append(out.Capture.Files, f)
	}
	if tx.Commit() != nil {
		return CertificateBackup{}, nil, ErrCertificateStorage
	}
	return out, sealed, nil
}

// VerifyCertificateBackup reads a published artifact without dialing a device
// or changing the database. The key and blob reader must belong to the same
// stopped cold copy or the running instance (never concurrent offline rotation).
func (s *Store) VerifyCertificateBackup(ctx context.Context, id string, reader *blob.Reader, box *secret.Box) (CertificateBackup, error) {
	if reader == nil {
		return CertificateBackup{}, ErrCertificateStorage
	}
	out, sealed, e := s.certificateBackupSnapshot(ctx, id)
	if e != nil {
		return CertificateBackup{}, e
	}
	if e = verifyCertificateBytes(ctx, out.Capture, sealed, box, reader.WithContext(ctx)); e != nil {
		return CertificateBackup{}, e
	}
	return out, nil
}
