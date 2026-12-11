package recoveryexport

import (
	"bytes"
	"context"
	"database/sql"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/BlackVS/gonetik/internal/certcapture"
	"github.com/BlackVS/gonetik/internal/certcontainer"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"golang.org/x/crypto/ssh"
)

func selectCertificate(ctx context.Context, tx *sql.Tx, id string, maxBytes int64) (CertificateArtifact, error) {
	a := CertificateArtifact{OperationID: id}
	var metadataSize, sealedSize, scalarSize int64
	// CAST measures UTF-8 bytes rather than SQLite's character count. Fetch
	// lengths before any potentially large source, report or scalar field.
	err := tx.QueryRowContext(ctx, `SELECT
	 length(CAST(c.source_json AS BLOB))+length(CAST(c.requirements_json AS BLOB))+COALESCE(length(CAST(c.report_json AS BLOB)),0),
	 COALESCE(length(c.password_sealed),0),
	 length(CAST(c.device_instance_id AS BLOB))+length(CAST(c.blob_id AS BLOB))+length(c.selected_sha256)+length(CAST(c.created_at AS BLOB))+COALESCE(length(CAST(c.verified_at AS BLOB)),0)+length(CAST(b.published_at AS BLOB))
	 FROM certificate_captures c JOIN certificate_backups b ON b.operation_id=c.operation_id WHERE c.operation_id=? AND c.state='published'`, id).Scan(&metadataSize, &sealedSize, &scalarSize)
	if err != nil || metadataSize <= 0 || metadataSize > 1<<20 || sealedSize > 4096 || scalarSize > 512 {
		return a, errCertificateRead
	}
	var current sql.NullInt64
	var blobID, created, verified, published string
	var selected, source, requirements, report []byte
	var mode, allow int
	err = tx.QueryRowContext(ctx, `SELECT c.device_id,c.device_id_at_capture,c.device_instance_id,c.blob_id,c.selected_sha256,c.mode,c.allow_private_ca,c.source_json,c.requirements_json,c.report_json,c.created_at,c.verified_at,b.published_at
	 FROM certificate_captures c JOIN certificate_backups b ON b.operation_id=c.operation_id WHERE c.operation_id=? AND c.state='published'`, id).Scan(&current, &a.Binding.DeviceID, &a.Binding.InstanceID, &blobID, &selected, &mode, &allow, &source, &requirements, &report, &created, &verified, &published)
	if err != nil || a.Binding.DeviceID <= 0 || len(a.Binding.InstanceID) != 32 || !hexSize(a.Binding.InstanceID, 16) || blobID != id || len(selected) != 32 || (mode != 1 && mode != 2) || (allow != 0 && allow != 1) || (mode == 1 && (allow != 0 || sealedSize != 0)) || (mode == 2 && sealedSize <= 28) {
		return a, errCertificateRead
	}
	a.Detached = !current.Valid
	if current.Valid {
		var matches int
		if current.Int64 != a.Binding.DeviceID || tx.QueryRowContext(ctx, `SELECT count(*) FROM devices WHERE id=? AND instance_id=?`, current.Int64, a.Binding.InstanceID).Scan(&matches) != nil || matches != 1 {
			return a, errCertificateRead
		}
	}
	copy(a.Selection.SHA256[:], selected)
	a.Selection.Mode = certcontainer.Mode(mode)
	a.Selection.AllowPrivateCA = allow == 1
	if a.Selection.SHA256 == ([32]byte{}) || !decodeCertificateJSON(source, &a.Source) || !decodeCertificateJSON(requirements, &a.Requirements) || !decodeCertificateJSON(report, &a.Report) || !validRecoverySource(a.Source) || !validRecoveryRequirements(a.Requirements) || !validRecoveryReport(a.Report, a.Selection, maxBytes) {
		return a, errCertificateRead
	}
	if a.Selection.Mode == certcontainer.PrivateKeyRequired && a.Source.Authority == certcapture.AuthorityYes && !a.Selection.AllowPrivateCA {
		return a, errCertificateRead
	}
	for _, item := range []struct {
		raw string
		out *time.Time
	}{{created, &a.CreatedAt}, {verified, &a.VerifiedAt}, {published, &a.PublishedAt}} {
		t, e := time.Parse(time.RFC3339Nano, item.raw)
		if e != nil {
			return a, errCertificateRead
		}
		*item.out = t.UTC()
	}
	// Receipt identity is immutable even while remote cleanup remains pending.
	var receiptHash []byte
	var receiptSize int64
	if tx.QueryRowContext(ctx, `SELECT size_bytes,sha256 FROM certificate_capture_files WHERE operation_id=? AND role='artifact' AND length(sha256)=32`, id).Scan(&receiptSize, &receiptHash) != nil || receiptSize != int64(a.Report.SizeBytes) || !bytes.Equal(receiptHash, a.Report.SHA256[:]) {
		return a, errCertificateRead
	}
	a.Attempt, err = selectCertificateAttempt(ctx, tx, a, current)
	if err != nil {
		return a, err
	}
	return a, nil
}

func validRecoveryText(s string, max int, empty bool) bool {
	if (!empty && s == "") || len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func validRecoverySource(s certcapture.Source) bool {
	if !validRecoveryText(s.OSVersion, 256, false) || !strings.HasPrefix(s.OSVersion, "7.") || !validRecoveryText(s.CertificateID, 4096, false) || !validRecoveryText(s.Name, 4096, true) || s.Authority > certcapture.AuthorityYes || len(s.TrustStore) > 512 || len(s.PinnedHostKey) > 16<<10 {
		return false
	}
	k, _, opts, rest, err := ssh.ParseAuthorizedKey([]byte(s.PinnedHostKey))
	if err != nil || len(opts) != 0 || strings.TrimSpace(string(rest)) != "" || strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) != s.PinnedHostKey {
		return false
	}
	for _, v := range s.TrustStore {
		if !validRecoveryText(v, 256, false) {
			return false
		}
	}
	return true
}

func validRecoveryRequirements(r sqlite.CertificateRequirements) bool {
	if (!r.ChainKnown && len(r.ChainSHA256) > 0) || (!r.ServicesKnown && len(r.Services) > 0) || len(r.ChainSHA256) > 512 || len(r.Services) > 512 {
		return false
	}
	seen := map[string]bool{}
	for _, v := range r.ChainSHA256 {
		if len(v) != 64 || !hexSize(v, 32) || seen[v] {
			return false
		}
		seen[v] = true
	}
	seen = map[string]bool{}
	for _, v := range r.Services {
		if !validRecoveryText(v, 256, false) || seen[v] {
			return false
		}
		seen[v] = true
	}
	return true
}

func validRecoveryReport(r certcontainer.Report, s certcapture.Selection, maxBytes int64) bool {
	if r.SizeBytes <= 0 || int64(r.SizeBytes) > maxBytes || r.SHA256 == ([32]byte{}) || r.Selected.SHA256 != s.SHA256 || r.Selected.SPKISHA256 == ([32]byte{}) || len(r.Others) > 15 {
		return false
	}
	if s.Mode == certcontainer.PublicOnly && r.HasPrivateKey || s.Mode == certcontainer.PrivateKeyRequired && (!r.HasPrivateKey || !r.HasMAC) {
		return false
	}
	if s.Mode == certcontainer.PrivateKeyRequired && !s.AllowPrivateCA && (!r.Selected.BasicConstraintsKnown || r.Selected.IsCA || r.Selected.KeyCertSign) {
		return false
	}
	for i, v := range r.Others {
		if v.SHA256 == ([32]byte{}) || v.SPKISHA256 == ([32]byte{}) || v.SHA256 == s.SHA256 || (i > 0 && bytes.Compare(r.Others[i-1].SHA256[:], v.SHA256[:]) >= 0) {
			return false
		}
	}
	return true
}

func selectCertificateAttempt(ctx context.Context, tx *sql.Tx, a CertificateArtifact, current sql.NullInt64) (*CertificateAttempt, error) {
	var n int
	if tx.QueryRowContext(ctx, `SELECT count(*) FROM certificate_attempt_items WHERE operation_id=?`, a.OperationID).Scan(&n) != nil {
		return nil, errCertificateRead
	}
	if n == 0 {
		return nil, nil
	}
	if n != 1 {
		return nil, errCertificateRead
	}
	var size, fields int64
	var count int
	err := tx.QueryRowContext(ctx, `SELECT length(CAST(t.manifest_json AS BLOB)),length(CAST(t.id AS BLOB))+length(CAST(t.device_instance_id AS BLOB))+length(CAST(t.pinned_host_key AS BLOB))+length(CAST(t.state AS BLOB))
	 FROM certificate_attempt_items i JOIN certificate_attempts t ON t.id=i.attempt_id WHERE i.operation_id=?`, a.OperationID).Scan(&size, &fields)
	if err != nil || size <= 0 || size > 1<<20 || fields > 17<<10 {
		return nil, errCertificateRead
	}
	// Even SQLite's JSON parser runs only after the encoded byte bound passes.
	err = tx.QueryRowContext(ctx, `SELECT json_array_length(t.manifest_json) FROM certificate_attempt_items i JOIN certificate_attempts t ON t.id=i.attempt_id WHERE i.operation_id=?`, a.OperationID).Scan(&count)
	if err != nil || count < 1 || count > 64 {
		return nil, errCertificateRead
	}
	p := &CertificateAttempt{SelectionCount: count}
	var device sql.NullInt64
	var binding certcapture.Binding
	var pin string
	var raw []byte
	err = tx.QueryRowContext(ctx, `SELECT t.id,t.state,i.position,t.device_id,t.device_id_at_capture,t.device_instance_id,t.pinned_host_key,t.manifest_json
	 FROM certificate_attempt_items i JOIN certificate_attempts t ON t.id=i.attempt_id WHERE i.operation_id=?`, a.OperationID).Scan(&p.ID, &p.State, &p.Position, &device, &binding.DeviceID, &binding.InstanceID, &pin, &raw)
	if err != nil || len(p.ID) != 32 || !hexSize(p.ID, 16) || (p.State != "running" && p.State != "captured" && p.State != "incomplete") || p.Position < 0 || p.Position >= count || binding != a.Binding || device != current || pin != a.Source.PinnedHostKey {
		return nil, errCertificateRead
	}
	var items []sqlite.CertificateAttemptSelection
	if !decodeCertificateJSON(raw, &items) || len(items) != count {
		return nil, errCertificateRead
	}
	seen := map[[32]byte]bool{}
	for _, v := range items {
		s := v.Selection
		if s.SHA256 == ([32]byte{}) || seen[s.SHA256] || (s.Mode != certcontainer.PublicOnly && s.Mode != certcontainer.PrivateKeyRequired) || (s.Mode == certcontainer.PublicOnly && s.AllowPrivateCA) || !validRecoveryRequirements(v.Requirements) {
			return nil, errCertificateRead
		}
		seen[s.SHA256] = true
	}
	v := items[p.Position]
	if v.Selection != a.Selection || v.Requirements.ChainKnown != a.Requirements.ChainKnown || v.Requirements.ServicesKnown != a.Requirements.ServicesKnown || !slices.Equal(v.Requirements.ChainSHA256, a.Requirements.ChainSHA256) || !slices.Equal(v.Requirements.Services, a.Requirements.Services) {
		return nil, errCertificateRead
	}
	return p, nil
}
