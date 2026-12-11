package recoveryexport

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/BlackVS/gonetik/internal/certcapture"
	"github.com/BlackVS/gonetik/internal/certcontainer"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

type CaptureCustodyReport struct {
	Captures                 int64 `json:"captures"`
	Incomplete               int64 `json:"incomplete"`
	PendingRemoteCleanup     int64 `json:"pending_remote_cleanup"`
	RetainedUnpublishedFiles int64 `json:"retained_unpublished_files"`
	PartialFiles             int64 `json:"partial_files"`
	DecodedBytes             int64 `json:"decoded_bytes"`
}

// VerifyCaptureCustody preserves incomplete captures and remote cleanup receipts.
// A receipt describes a router file; it never implies that file is local or that
// this offline check has confirmed its current remote existence or ownership.
func (r *Reader) VerifyCaptureCustody(ctx context.Context, records, decodedBytes int64) (report CaptureCustodyReport, err error) {
	defer func() {
		if err != nil {
			report = CaptureCustodyReport{}
			err = errors.Join(errors.New("cannot validate certificate capture custody"), ctx.Err())
		}
	}()
	if records <= 0 || decodedBytes <= 0 {
		return report, errCertificateRead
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
	refs, e := tx.QueryContext(ctx, `PRAGMA foreign_key_check`)
	if e != nil {
		return report, e
	}
	bad := refs.Next()
	e = errors.Join(refs.Err(), refs.Close())
	if bad || e != nil {
		return report, errCertificateRead
	}
	if tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM certificate_publication_claims p JOIN certificate_captures c ON c.operation_id=p.operation_id WHERE c.state='prepared') OR EXISTS(SELECT 1 FROM certificate_blob_deletions d JOIN certificate_captures c ON c.blob_id=d.blob_id WHERE c.state!='failed')`).Scan(&bad) != nil || bad {
		return report, errCertificateRead
	}
	if err = verifyCaptureAttempts(ctx, tx, records); err != nil {
		return report, err
	}
	var count, fileCount int64
	if tx.QueryRowContext(ctx, `SELECT count(*) FROM certificate_captures`).Scan(&count) != nil || tx.QueryRowContext(ctx, `SELECT count(*) FROM certificate_capture_files`).Scan(&fileCount) != nil || count > records || fileCount > records-count {
		return report, errCertificateRead
	}
	for after := ""; ; {
		var id string
		e := tx.QueryRowContext(ctx, `SELECT CASE WHEN typeof(operation_id)='text' AND length(CAST(operation_id AS BLOB))=32 THEN operation_id ELSE NULL END FROM certificate_captures WHERE operation_id>? ORDER BY operation_id LIMIT 1`, after).Scan(&id)
		if errors.Is(e, sql.ErrNoRows) {
			break
		}
		if e != nil || !instanceHex(id, 32) || report.Captures >= count {
			return report, errCertificateRead
		}
		after = id
		a, state, published, e := readCaptureCustody(ctx, tx, r, id)
		if e != nil {
			return report, e
		}
		if e = verifyCaptureReceipts(ctx, tx, a, &report); e != nil {
			return report, e
		}
		if !published {
			report.Incomplete++
		}
		path := filepath.Join(r.dir, "blobs", id[:2], id+".age")
		if info, e := os.Lstat(path + ".tmp"); e == nil {
			if checkPath(path+".tmp", false) != nil || info.Size() > certcontainer.MaxBytes+65536 {
				return report, errCertificateRead
			}
			report.PartialFiles++
		} else if !os.IsNotExist(e) {
			return report, e
		}
		_, e = os.Lstat(path)
		if e == nil && !published {
			if a.Report.SizeBytes == 0 || state == "prepared" {
				return report, errCertificateRead
			}
			content, e := r.readCertificate(ctx, tx, a, decodedBytes-report.DecodedBytes)
			if e != nil {
				return report, e
			}
			report.DecodedBytes += int64(len(content.data))
			clear(content.data)
			report.RetainedUnpublishedFiles++
		} else if e != nil && !os.IsNotExist(e) {
			return report, e
		}
		// Published payloads are mandatory and authenticated by VerifyHistory.
		report.Captures++
	}
	if report.Captures != count {
		return report, errCertificateRead
	}
	err = tx.Commit()
	return report, err
}

func readCaptureCustody(ctx context.Context, tx *sql.Tx, r *Reader, id string) (a CertificateArtifact, state string, published bool, err error) {
	a.OperationID = id
	var metadata, scalars, sealedSize int64
	err = tx.QueryRowContext(ctx, `SELECT length(CAST(source_json AS BLOB))+length(CAST(requirements_json AS BLOB))+coalesce(length(CAST(report_json AS BLOB)),0),length(CAST(device_instance_id AS BLOB))+length(CAST(blob_id AS BLOB))+length(selected_sha256)+length(CAST(state AS BLOB))+length(CAST(failure_stage AS BLOB))+length(CAST(created_at AS BLOB))+length(CAST(updated_at AS BLOB))+coalesce(length(CAST(verified_at AS BLOB)),0),coalesce(length(password_sealed),0) FROM certificate_captures WHERE operation_id=?`, id).Scan(&metadata, &scalars, &sealedSize)
	if err != nil || metadata > 1<<20 || scalars > 1024 || sealedSize > 4096 {
		return a, state, false, errCertificateRead
	}
	var current sql.NullInt64
	var blob, failure, created, updated string
	var verified sql.NullString
	var selected, source, requirements, rawReport, sealed []byte
	var mode, allow int
	var revision int64
	err = tx.QueryRowContext(ctx, `SELECT device_id,device_id_at_capture,device_instance_id,blob_id,selected_sha256,mode,allow_private_ca,source_json,requirements_json,report_json,password_sealed,state,failure_stage,created_at,updated_at,verified_at,revision,EXISTS(SELECT 1 FROM certificate_backups b WHERE b.operation_id=c.operation_id) FROM certificate_captures c WHERE operation_id=?`, id).Scan(&current, &a.Binding.DeviceID, &a.Binding.InstanceID, &blob, &selected, &mode, &allow, &source, &requirements, &rawReport, &sealed, &state, &failure, &created, &updated, &verified, &revision, &published)
	if err != nil || a.Binding.DeviceID <= 0 || !instanceHex(a.Binding.InstanceID, 32) || blob != id || len(selected) != 32 || revision <= 0 || (mode != 1 && mode != 2) || (allow != 0 && allow != 1) || mode == 1 && allow != 0 || (current.Valid && current.Int64 != a.Binding.DeviceID) {
		return a, state, false, errCertificateRead
	}
	a.Detached = !current.Valid
	if current.Valid {
		var instance string
		if tx.QueryRowContext(ctx, `SELECT instance_id FROM devices WHERE id=?`, current.Int64).Scan(&instance) != nil || instance != a.Binding.InstanceID {
			return a, state, false, errCertificateRead
		}
	}
	copy(a.Selection.SHA256[:], selected)
	a.Selection.Mode = certcontainer.Mode(mode)
	a.Selection.AllowPrivateCA = allow == 1
	if a.Selection.SHA256 == ([32]byte{}) || !decodeCertificateJSON(source, &a.Source) || !decodeCertificateJSON(requirements, &a.Requirements) || !validRecoverySource(a.Source) || !validRecoveryRequirements(a.Requirements) {
		return a, state, false, errCertificateRead
	}
	if mode == 2 && a.Source.Authority == certcapture.AuthorityYes && !a.Selection.AllowPrivateCA {
		return a, state, false, errCertificateRead
	}
	if mode == 2 {
		password, e := r.box.Open(sealed, secret.CertificateCapturePasswordAAD(a.Binding.DeviceID, a.Binding.InstanceID, id))
		valid := e == nil && len(password) == 64 && hexSize(string(password), 32)
		clear(password)
		if !valid {
			return a, state, false, errCertificateRead
		}
	} else if len(sealed) != 0 {
		return a, state, false, errCertificateRead
	}
	if state != "prepared" && state != "verified" && state != "published" && state != "failed" || (state == "published") != published || (state == "failed") != (failure != "") {
		return a, state, false, errCertificateRead
	}
	if failure != "" && failure != "capture" && failure != "verify" && failure != "publication" && failure != "interrupted" {
		return a, state, false, errCertificateRead
	}
	if len(rawReport) > 0 {
		if state == "prepared" || !verified.Valid || !decodeCertificateJSON(rawReport, &a.Report) || !validRecoveryReport(a.Report, a.Selection, certcontainer.MaxBytes) {
			return a, state, false, errCertificateRead
		}
	} else if verified.Valid || state == "verified" || state == "published" {
		return a, state, false, errCertificateRead
	}
	for _, stamp := range []string{created, updated} {
		if _, e := time.Parse(time.RFC3339Nano, stamp); e != nil {
			return a, state, false, errCertificateRead
		}
	}
	if verified.Valid {
		if _, e := time.Parse(time.RFC3339Nano, verified.String); e != nil {
			return a, state, false, errCertificateRead
		}
	}
	if _, e := selectCertificateAttempt(ctx, tx, a, current); e != nil {
		return a, state, false, e
	}
	return a, state, published, nil
}

func verifyCaptureReceipts(ctx context.Context, tx *sql.Tx, a CertificateArtifact, report *CaptureCustodyReport) error {
	var expected int
	if tx.QueryRowContext(ctx, `SELECT count(*) FROM certificate_capture_files WHERE operation_id=?`, a.OperationID).Scan(&expected) != nil {
		return errCertificateRead
	}
	rows, err := tx.QueryContext(ctx, `SELECT role,name,router_id,size_bytes,sha256,cleanup_state,revision,observed_at FROM certificate_capture_files WHERE operation_id=? AND length(CAST(role AS BLOB))<=16 AND length(CAST(name AS BLOB))<=128 AND coalesce(length(CAST(router_id AS BLOB)),0)<=4096 AND coalesce(length(sha256),0)<=32 AND length(CAST(cleanup_state AS BLOB))<=32 AND coalesce(length(CAST(observed_at AS BLOB)),0)<=128`, a.OperationID)
	if err != nil {
		return err
	}
	defer rows.Close()
	seen := map[string]bool{}
	for rows.Next() {
		var role, name, cleanup string
		var router, observed sql.NullString
		var size sql.NullInt64
		var digest []byte
		var revision int64
		if rows.Scan(&role, &name, &router, &size, &digest, &cleanup, &revision, &observed) != nil || seen[role] || revision <= 0 {
			return errCertificateRead
		}
		seen[role] = true
		if role != "artifact" && !(role == "probe" && a.Selection.Mode == certcontainer.PrivateKeyRequired) || name != "gonetik-cert-"+a.OperationID+"-"+role+".p12" {
			return errCertificateRead
		}
		if router.Valid {
			if router.String == "" || !size.Valid || size.Int64 <= 0 || size.Int64 > certcontainer.MaxBytes || len(digest) != 32 || !observed.Valid {
				return errCertificateRead
			}
			if _, e := time.Parse(time.RFC3339Nano, observed.String); e != nil {
				return errCertificateRead
			}
		} else if size.Valid || len(digest) != 0 || observed.Valid {
			return errCertificateRead
		}
		if role == "artifact" && a.Report.SizeBytes > 0 && (!size.Valid || size.Int64 != int64(a.Report.SizeBytes) || !bytes.Equal(digest, a.Report.SHA256[:])) {
			return errCertificateRead
		}
		switch cleanup {
		case "pending", "ownership_changed":
			report.PendingRemoteCleanup++
		case "removed":
			if !router.Valid {
				return errCertificateRead
			}
		case "absent":
		default:
			return errCertificateRead
		}
	}
	want := 1
	if a.Selection.Mode == certcontainer.PrivateKeyRequired {
		want = 2
	}
	if len(seen) != want || expected != want {
		return errCertificateRead
	}
	return rows.Err()
}

func verifyCaptureAttempts(ctx context.Context, tx *sql.Tx, limit int64) error {
	var count, seen int64
	if tx.QueryRowContext(ctx, `SELECT count(*) FROM certificate_attempts`).Scan(&count) != nil || count > limit {
		return errCertificateRead
	}
	for after := ""; ; {
		var id, state, pin, instance string
		var device int64
		var finished sql.NullString
		var raw []byte
		err := tx.QueryRowContext(ctx, `SELECT id,state,pinned_host_key,device_instance_id,device_id_at_capture,finished_at,manifest_json FROM certificate_attempts WHERE id>? AND length(CAST(id AS BLOB))=32 AND length(CAST(state AS BLOB))<=16 AND length(CAST(pinned_host_key AS BLOB))<=16384 AND length(CAST(device_instance_id AS BLOB))=32 AND coalesce(length(CAST(finished_at AS BLOB)),0)<=128 AND length(CAST(manifest_json AS BLOB))<=1048576 ORDER BY id LIMIT 1`, after).Scan(&id, &state, &pin, &instance, &device, &finished, &raw)
		if errors.Is(err, sql.ErrNoRows) {
			break
		}
		if err != nil || !instanceHex(id, 32) || !instanceHex(instance, 32) || device <= 0 || seen >= count {
			return errCertificateRead
		}
		after = id
		seen++
		if state != "running" && state != "captured" && state != "incomplete" || (state == "running") == finished.Valid {
			return errCertificateRead
		}
		if finished.Valid {
			if _, err = time.Parse(time.RFC3339Nano, finished.String); err != nil {
				return errCertificateRead
			}
		}
		if !validRecoverySource(certcapture.Source{OSVersion: "7.validation", CertificateID: "*1", PinnedHostKey: pin}) {
			return errCertificateRead
		}
		var items []sqlite.CertificateAttemptSelection
		if !decodeCertificateJSON(raw, &items) || len(items) < 1 || len(items) > 64 {
			return errCertificateRead
		}
		identities := map[[32]byte]bool{}
		for _, item := range items {
			s := item.Selection
			if s.SHA256 == ([32]byte{}) || identities[s.SHA256] || s.Mode != certcontainer.PublicOnly && s.Mode != certcontainer.PrivateKeyRequired || s.Mode == certcontainer.PublicOnly && s.AllowPrivateCA || !validRecoveryRequirements(item.Requirements) {
				return errCertificateRead
			}
			identities[s.SHA256] = true
		}
		if state == "captured" {
			var published int
			if tx.QueryRowContext(ctx, `SELECT count(*) FROM certificate_attempt_items i JOIN certificate_backups b ON b.operation_id=i.operation_id WHERE i.attempt_id=?`, id).Scan(&published) != nil || published != len(items) {
				return errCertificateRead
			}
		}
	}
	if seen != count {
		return errCertificateRead
	}
	return ctx.Err()
}
