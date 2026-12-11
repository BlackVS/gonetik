package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/BlackVS/gonetik/internal/certcapture"
	"github.com/BlackVS/gonetik/internal/certcontainer"
)

// These are journal inspection records, never readable backup handles. Secret
// ciphertexts have a separate rotation-only API; no plaintext is returned here.
type CertificateCapture struct {
	Metadata                         certcapture.Metadata
	CurrentDeviceID                  *int64
	Source                           certcapture.Source
	Requirements                     CertificateRequirements
	State, FailureStage              string
	Revision                         int64
	CreatedAt, UpdatedAt, VerifiedAt string
	Report                           *certcontainer.Report
	Files                            []CertificateCaptureFile
}
type CertificateCaptureFile struct {
	Role     certcapture.Role
	Name     string
	Receipt  *certcapture.FileReceipt
	Cleanup  certcapture.Cleanup
	Revision int64
}

func readCertificateCapture(ctx context.Context, q certificateQuerier, id string) (CertificateCapture, error) {
	var c CertificateCapture
	var device sql.NullInt64
	var source, requirements string
	var report, verified sql.NullString
	var hash []byte
	m := &c.Metadata
	e := q.QueryRowContext(ctx, `SELECT operation_id,device_id,device_id_at_capture,device_instance_id,blob_id,
	 selected_sha256,mode,allow_private_ca,source_json,requirements_json,state,failure_stage,revision,created_at,updated_at,verified_at,report_json
	 FROM certificate_captures WHERE operation_id=?`, id).Scan(&m.OperationID, &device, &m.Binding.DeviceID, &m.Binding.InstanceID, &m.BlobID, &hash, &m.Selection.Mode, &m.Selection.AllowPrivateCA, &source, &requirements, &c.State, &c.FailureStage, &c.Revision, &c.CreatedAt, &c.UpdatedAt, &verified, &report)
	if e != nil {
		return c, ErrCertificateJournal
	}
	if len(hash) != 32 || json.Unmarshal([]byte(source), &c.Source) != nil || json.Unmarshal([]byte(requirements), &c.Requirements) != nil {
		return CertificateCapture{}, ErrCertificateJournal
	}
	copy(m.Selection.SHA256[:], hash)
	m.ArtifactName = "gonetik-cert-" + m.OperationID + "-artifact.p12"
	if m.Selection.Mode == certcontainer.PrivateKeyRequired {
		m.ProbeName = "gonetik-cert-" + m.OperationID + "-probe.p12"
	}
	if device.Valid {
		v := device.Int64
		c.CurrentDeviceID = &v
	}
	c.VerifiedAt = verified.String
	if report.Valid {
		var r certcontainer.Report
		if json.Unmarshal([]byte(report.String), &r) != nil {
			return CertificateCapture{}, ErrCertificateJournal
		}
		c.Report = &r
	}
	return c, nil
}
func readCertificateFile(ctx context.Context, q certificateQuerier, id string, role certcapture.Role) (CertificateCaptureFile, error) {
	var f CertificateCaptureFile
	var router sql.NullString
	var size sql.NullInt64
	var hash []byte
	e := q.QueryRowContext(ctx, `SELECT role,name,router_id,size_bytes,sha256,cleanup_state,revision FROM certificate_capture_files WHERE operation_id=? AND role=?`, id, role).Scan(&f.Role, &f.Name, &router, &size, &hash, &f.Cleanup, &f.Revision)
	if e != nil {
		return f, ErrCertificateJournal
	}
	if router.Valid {
		if !size.Valid || len(hash) != 32 {
			return f, ErrCertificateJournal
		}
		f.Receipt = &certcapture.FileReceipt{OperationID: id, Role: role, Name: f.Name, RouterID: router.String, Size: size.Int64}
		copy(f.Receipt.SHA256[:], hash)
	}
	return f, nil
}
func (s *Store) GetCertificateCapture(ctx context.Context, id string) (CertificateCapture, error) {
	tx, e := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if e != nil {
		return CertificateCapture{}, ErrCertificateJournal
	}
	defer tx.Rollback()
	c, e := readCertificateCapture(ctx, tx, id)
	if e != nil {
		return c, e
	}
	roles := []certcapture.Role{certcapture.ArtifactFile}
	if c.Metadata.ProbeName != "" {
		roles = append(roles, certcapture.Probe)
	}
	for _, role := range roles {
		f, e := readCertificateFile(ctx, tx, id, role)
		if e != nil {
			return CertificateCapture{}, e
		}
		c.Files = append(c.Files, f)
	}
	if tx.Commit() != nil {
		return CertificateCapture{}, ErrCertificateJournal
	}
	return c, nil
}

// PendingCertificateCleanup preserves changed ownership as an unresolved
// obligation. It neither reconnects nor infers ownership from a reserved name.
func (s *Store) PendingCertificateCleanup(ctx context.Context, limit int) ([]CertificateCapture, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	rows, e := s.db.QueryContext(ctx, `SELECT operation_id FROM certificate_captures c WHERE EXISTS
	 (SELECT 1 FROM certificate_capture_files f WHERE f.operation_id=c.operation_id AND f.cleanup_state IN ('pending','ownership_changed'))
	 ORDER BY created_at,operation_id LIMIT ?`, limit)
	if e != nil {
		return nil, ErrCertificateJournal
	}
	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) != nil {
			rows.Close()
			return nil, ErrCertificateJournal
		}
		ids = append(ids, id)
	}
	e = rows.Err()
	closeErr := rows.Close()
	if e != nil || closeErr != nil {
		return nil, ErrCertificateJournal
	}
	out := make([]CertificateCapture, 0, len(ids))
	for _, id := range ids {
		c, e := s.GetCertificateCapture(ctx, id)
		if e != nil {
			return nil, e
		}
		out = append(out, c)
	}
	return out, nil
}

type CertificateCaptureSecret struct {
	Binding     certcapture.Binding
	OperationID string
	Sealed      []byte
}

// ListCertificateCaptureSecrets includes detached, failed and published rows;
// their immutable AAD binding survives device deletion and key rotation.
func (s *Store) ListCertificateCaptureSecrets(ctx context.Context) ([]CertificateCaptureSecret, error) {
	rows, e := s.db.QueryContext(ctx, `SELECT device_id_at_capture,device_instance_id,operation_id,password_sealed
	 FROM certificate_captures WHERE password_sealed IS NOT NULL ORDER BY operation_id`)
	if e != nil {
		return nil, ErrCertificateJournal
	}
	defer rows.Close()
	var out []CertificateCaptureSecret
	for rows.Next() {
		var v CertificateCaptureSecret
		if rows.Scan(&v.Binding.DeviceID, &v.Binding.InstanceID, &v.OperationID, &v.Sealed) != nil {
			return nil, ErrCertificateJournal
		}
		out = append(out, v)
	}
	if rows.Err() != nil {
		return nil, ErrCertificateJournal
	}
	return out, nil
}
func (s *Store) CompareAndSwapCertificateSecret(ctx context.Context, p CertificateCaptureSecret, sealed []byte) error {
	if !certificateHex(p.OperationID, 32) || !certificateHex(p.Binding.InstanceID, 32) || p.Binding.DeviceID < 1 || len(sealed) <= 28 {
		return ErrCertificateConflict
	}
	return s.certificateTx(ctx, func(tx *sql.Tx) error {
		return certificateCAS(tx.ExecContext(ctx, `UPDATE certificate_captures SET password_sealed=?
		 WHERE operation_id=? AND device_id_at_capture=? AND device_instance_id=? AND mode=2 AND password_sealed=?`, sealed, p.OperationID, p.Binding.DeviceID, p.Binding.InstanceID, p.Sealed))
	})
}
