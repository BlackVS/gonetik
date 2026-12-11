package recoveryexport

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/BlackVS/gonetik/internal/certcapture"
	"github.com/BlackVS/gonetik/internal/certcontainer"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

// CertificateSelection is the version-2 read boundary. Ordinary is nil for a
// certificate-only read. Certificate IDs never broaden ordinary selection.
type CertificateSelection struct {
	Ordinary     *Selection
	OperationIDs []string
}

// CertificateArtifact is internal recovery metadata, NOT the portable JSON
// schema. The archive writer must explicitly project its fields to version 2.
type CertificateArtifact struct {
	OperationID, Path                  string
	Binding                            certcapture.Binding
	Detached                           bool
	Selection                          certcapture.Selection
	CreatedAt, VerifiedAt, PublishedAt time.Time
	Report                             certcontainer.Report
	Source                             certcapture.Source
	Requirements                       sqlite.CertificateRequirements
	Attempt                            *CertificateAttempt
}

type CertificateAttempt struct {
	ID, State                string
	Position, SelectionCount int
}

// Secret state stays behind a pointer, including fmt's invalid-verb fallback.
// Accessors explicitly release secrets; callers must not log their results.
type CertificateContent struct{ *certificateContent }
type certificateContent struct {
	artifact CertificateArtifact
	data     []byte
	password string
}

func (c CertificateContent) Metadata() CertificateArtifact { return c.artifact }
func (c CertificateContent) Data() []byte                  { return c.data }
func (c CertificateContent) Password() string              { return c.password }
func (c CertificateContent) Format(s fmt.State, verb rune) {
	_, _ = io.WriteString(s, "CertificateContent{<redacted>}")
}
func (c CertificateContent) MarshalJSON() ([]byte, error) {
	return nil, errors.New("certificate content cannot be serialized")
}

var errCertificateRead = errors.New("cold-copy certificate metadata, password or payload verification failed")

// ReadCertificates resolves all metadata in one immutable transaction before
// any callback. It visits ordinary streams first, then sorted operation IDs,
// sharing TotalBytes across both. maxBytes must be positive and <= MaxBytes.
// Discard ALL output on error, even after earlier successful callbacks. As in
// Read, retaining callback data escapes the one-payload memory bound. No archive
// is written and no CLI feature is activated by this API.
func (r *Reader) ReadCertificates(ctx context.Context, selection CertificateSelection, maxBytes int64, ordinary func(Content) error, visit func(CertificateContent) error) ([]Device, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if maxBytes <= 0 || maxBytes > certcontainer.MaxBytes || visit == nil {
		return nil, errors.New("invalid certificate selection, limit or visitor")
	}
	selection, err := normalizeCertificateSelection(selection)
	if err != nil {
		return nil, err
	}
	if selection.Ordinary != nil {
		if ordinary == nil {
			return nil, errors.New("ordinary artifact visitor is required")
		}
	}
	if err = checkSidecars(r.dir); err != nil {
		return nil, err
	}
	tx, err := r.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, errCertificateRead
	}
	defer tx.Rollback()
	if err = sqlite.CheckRecoverySchema(ctx, tx); err != nil {
		return nil, err
	}
	devices := []Device{}
	var selected []selectedArtifact
	if selection.Ordinary != nil {
		devices, err = selectDevices(ctx, tx, selection.Ordinary.DeviceIDs, selection.Ordinary.AllDevices)
		if err != nil {
			return nil, err
		}
		for _, d := range devices {
			for _, k := range selection.Ordinary.Kinds {
				a, e := r.selectArtifact(ctx, tx, d.ID, k)
				if e != nil {
					return nil, e
				}
				selected = append(selected, a)
			}
		}
	}
	certs := make([]CertificateArtifact, 0, len(selection.OperationIDs))
	for i, id := range selection.OperationIDs {
		a, e := selectCertificate(ctx, tx, id, maxBytes)
		if e != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, e
		}
		a.Path = fmt.Sprintf("certificates/%d.p12", i+1)
		certs = append(certs, a)
	}
	remaining := r.limits.TotalBytes
	for _, a := range selected {
		c, e := r.readContent(ctx, tx, a, remaining)
		if e != nil {
			return nil, e
		}
		remaining -= int64(len(c.Data))
		if e = ordinary(c); e != nil {
			return nil, visitorError{e}
		}
	}
	for _, a := range certs {
		c, e := r.readCertificate(ctx, tx, a, remaining)
		if e != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, e
		}
		remaining -= int64(len(c.data))
		if e = visit(c); e != nil {
			return nil, visitorError{e}
		}
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if tx.Commit() != nil {
		return nil, errCertificateRead
	}
	return devices, nil
}

func normalizeCertificateSelection(s CertificateSelection) (CertificateSelection, error) {
	if len(s.OperationIDs) < 1 || len(s.OperationIDs) > 64 {
		return CertificateSelection{}, errCertificateRead
	}
	for _, id := range s.OperationIDs {
		if len(id) != 32 || !hexSize(id, 16) {
			return CertificateSelection{}, errCertificateRead
		}
	}
	s.OperationIDs = slices.Clone(s.OperationIDs)
	slices.Sort(s.OperationIDs)
	for i := 1; i < len(s.OperationIDs); i++ {
		if s.OperationIDs[i] == s.OperationIDs[i-1] {
			return CertificateSelection{}, errCertificateRead
		}
	}
	if s.Ordinary != nil {
		ids, kinds, err := normalize(*s.Ordinary)
		if err != nil {
			return CertificateSelection{}, err
		}
		s.Ordinary = &Selection{DeviceIDs: ids, AllDevices: s.Ordinary.AllDevices, Kinds: kinds}
	}
	return s, nil
}

func (r *Reader) readCertificate(ctx context.Context, tx *sql.Tx, a CertificateArtifact, remaining int64) (CertificateContent, error) {
	var sealed []byte
	if tx.QueryRowContext(ctx, `SELECT password_sealed FROM certificate_captures WHERE operation_id=?`, a.OperationID).Scan(&sealed) != nil {
		return CertificateContent{}, errCertificateRead
	}
	return r.decodeCertificate(ctx, a, remaining, sealed, func(w io.Writer) error {
		path := filepath.Join(r.dir, "blobs", a.OperationID[:2], a.OperationID+".age")
		if checkPath(path, false) != nil {
			return errCertificateRead
		}
		// Stored age files have a small header and 16 bytes per 64 KiB chunk.
		// Leave 64 KiB for framing but refuse oversized ciphertext before parsing.
		info, err := os.Stat(path)
		if err != nil || info.Size() > int64(a.Report.SizeBytes)+(64<<10) {
			return errCertificateRead
		}

		return r.blobs.WithContext(ctx).Get(a.OperationID, w)
	})
}

func (r *Reader) decodeCertificate(ctx context.Context, a CertificateArtifact, remaining int64, sealed []byte, readBlob func(io.Writer) error) (CertificateContent, error) {
	if ctx.Err() != nil {
		return CertificateContent{}, ctx.Err()
	}
	if int64(a.Report.SizeBytes) > remaining {
		return CertificateContent{}, errCertificateRead
	}
	var password []byte
	if a.Selection.Mode == certcontainer.PrivateKeyRequired {
		var err error
		password, err = r.box.Open(sealed, secret.CertificateCapturePasswordAAD(a.Binding.DeviceID, a.Binding.InstanceID, a.OperationID))
		defer clear(password)
		if err != nil || len(password) != 64 || !hexSize(string(password), 32) {
			return CertificateContent{}, errCertificateRead
		}
	} else if len(sealed) != 0 {
		return CertificateContent{}, errCertificateRead
	}
	buf := &boundedBuffer{ctx: ctx, limit: int64(a.Report.SizeBytes)}
	if readBlob(buf) != nil || buf.Len() != a.Report.SizeBytes || sha256.Sum256(buf.Bytes()) != a.Report.SHA256 {
		return CertificateContent{}, errCertificateRead
	}
	if ctx.Err() != nil {
		return CertificateContent{}, ctx.Err()
	}
	report, err := certcontainer.Verify(buf.Bytes(), string(password), a.Selection.SHA256, a.Selection.Mode)
	if err != nil || !sameReport(report, a.Report) {
		return CertificateContent{}, errCertificateRead
	}
	if ctx.Err() != nil {
		return CertificateContent{}, ctx.Err()
	}
	return CertificateContent{&certificateContent{artifact: a, data: buf.Bytes(), password: string(password)}}, nil
}

func sameReport(a, b certcontainer.Report) bool {
	return a.SizeBytes == b.SizeBytes && a.SHA256 == b.SHA256 && a.Selected == b.Selected && a.HasPrivateKey == b.HasPrivateKey && a.HasMAC == b.HasMAC && slices.Equal(a.Others, b.Others)
}
