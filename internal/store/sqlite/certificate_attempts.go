package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/certcapture"
	"github.com/BlackVS/gonetik/internal/certcontainer"
)

var ErrCertificateAttempt = errors.New("certificate attempt checkpoint failed or was refused")

type CertificateAttemptSelection struct {
	Selection    certcapture.Selection
	Requirements CertificateRequirements
}
type CertificateAttemptItem struct {
	CertificateAttemptSelection
	OperationID string
	Published   bool
}

// Captured means all requested artifacts published before finalization. It is
// historical collection evidence, not current readback or recovery assurance.
type CertificateAttempt struct {
	ID                           string
	Binding                      certcapture.Binding
	CurrentDeviceID              *int64
	PinnedHostKey                string
	State, CreatedAt, FinishedAt string
	Items                        []CertificateAttemptItem
}

// ListCertificateAttemptIDs discovers retained history after restart. Page by
// the last returned ID; GetCertificateAttempt supplies the durable outcome.
func (s *Store) ListCertificateAttemptIDs(ctx context.Context, after string, limit int) ([]string, error) {
	if after != "" && !certificateHex(after, 32) {
		return nil, ErrCertificateAttempt
	}
	if limit < 1 || limit > 1000 {
		limit = 100
	}
	rows, e := s.db.QueryContext(ctx, `SELECT id FROM certificate_attempts WHERE id>? ORDER BY id LIMIT ?`, after, limit)
	if e != nil {
		return nil, ErrCertificateAttempt
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) != nil {
			return nil, ErrCertificateAttempt
		}
		ids = append(ids, id)
	}
	if rows.Err() != nil {
		return nil, ErrCertificateAttempt
	}
	return ids, nil
}

func (j *CertificateJournal) BeginCertificateAttempt(ctx context.Context, selections []CertificateAttemptSelection) (string, error) {
	if len(selections) < 1 || len(selections) > 64 {
		return "", ErrCertificateAttempt
	}
	seen := map[[32]byte]bool{}
	for _, item := range selections {
		s := item.Selection
		if s.SHA256 == ([32]byte{}) || seen[s.SHA256] || (s.Mode != certcontainer.PublicOnly && s.Mode != certcontainer.PrivateKeyRequired) || (s.Mode == certcontainer.PublicOnly && s.AllowPrivateCA) {
			return "", ErrCertificateAttempt
		}
		seen[s.SHA256] = true
		if _, e := j.store.NewCertificateJournal(j.binding, j.owner, j.pin, j.box, item.Requirements); e != nil {
			return "", ErrCertificateAttempt
		}
	}
	raw, e := json.Marshal(selections)
	if e != nil || len(raw) > 1<<20 {
		return "", ErrCertificateAttempt
	}
	id, e := blob.NewID()
	if e != nil {
		return "", ErrCertificateAttempt
	}
	e = j.store.certificateTx(ctx, func(tx *sql.Tx) error {
		if e := j.checkLease(ctx, tx, j.binding); e != nil {
			return e
		}
		_, e := tx.ExecContext(ctx, `INSERT INTO certificate_attempts(id,device_id,device_id_at_capture,device_instance_id,pinned_host_key,manifest_json,created_at) VALUES (?,?,?,?,?,?,?)`, id, j.binding.DeviceID, j.binding.DeviceID, j.binding.InstanceID, j.pin, string(raw), now())
		return e
	})
	if e != nil {
		return "", ErrCertificateAttempt
	}
	return id, nil
}

func readCertificateAttempt(ctx context.Context, tx *sql.Tx, id string) (CertificateAttempt, error) {
	var a CertificateAttempt
	if !certificateHex(id, 32) {
		return a, ErrCertificateAttempt
	}
	var device sql.NullInt64
	var finished sql.NullString
	var raw string
	e := tx.QueryRowContext(ctx, `SELECT id,device_id,device_id_at_capture,device_instance_id,pinned_host_key,manifest_json,state,created_at,finished_at FROM certificate_attempts WHERE id=?`, id).Scan(&a.ID, &device, &a.Binding.DeviceID, &a.Binding.InstanceID, &a.PinnedHostKey, &raw, &a.State, &a.CreatedAt, &finished)
	if e != nil || len(raw) > 1<<20 {
		return CertificateAttempt{}, ErrCertificateAttempt
	}
	var plan []CertificateAttemptSelection
	if json.Unmarshal([]byte(raw), &plan) != nil || len(plan) < 1 || len(plan) > 64 {
		return CertificateAttempt{}, ErrCertificateAttempt
	}
	a.FinishedAt = finished.String
	if device.Valid {
		a.CurrentDeviceID = &device.Int64
	}
	a.Items = make([]CertificateAttemptItem, len(plan))
	for n, item := range plan {
		a.Items[n].CertificateAttemptSelection = item
	}
	rows, e := tx.QueryContext(ctx, `SELECT i.position,i.operation_id,EXISTS(SELECT 1 FROM certificate_backups b JOIN certificate_captures c ON c.operation_id=b.operation_id WHERE b.operation_id=i.operation_id AND c.state='published') FROM certificate_attempt_items i WHERE i.attempt_id=? ORDER BY i.position`, id)
	if e != nil {
		return CertificateAttempt{}, ErrCertificateAttempt
	}
	defer rows.Close()
	for rows.Next() {
		var n int
		var operation string
		var published bool
		if rows.Scan(&n, &operation, &published) != nil || n < 0 || n >= len(a.Items) {
			return CertificateAttempt{}, ErrCertificateAttempt
		}
		a.Items[n].OperationID = operation
		a.Items[n].Published = published
	}
	if rows.Err() != nil {
		return CertificateAttempt{}, ErrCertificateAttempt
	}
	return a, nil
}

func (s *Store) GetCertificateAttempt(ctx context.Context, id string) (CertificateAttempt, error) {
	tx, e := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if e != nil {
		return CertificateAttempt{}, ErrCertificateAttempt
	}
	defer tx.Rollback()
	a, e := readCertificateAttempt(ctx, tx, id)
	if e != nil || tx.Commit() != nil {
		return CertificateAttempt{}, ErrCertificateAttempt
	}
	return a, nil
}

func (j *CertificateJournal) checkAttempt(ctx context.Context, tx *sql.Tx, id string) (CertificateAttempt, error) {
	a, e := readCertificateAttempt(ctx, tx, id)
	if e != nil || a.Binding != j.binding || a.CurrentDeviceID == nil || *a.CurrentDeviceID != j.binding.DeviceID || a.PinnedHostKey != j.pin || j.checkLease(ctx, tx, j.binding) != nil {
		return CertificateAttempt{}, ErrCertificateAttempt
	}
	return a, nil
}

// PrepareCertificateAttemptItem is the future coordinator's Prepare callback.
// A failed link rolls back the new capture, so export must not proceed.
func (j *CertificateJournal) PrepareCertificateAttemptItem(ctx context.Context, id string, position int, i *certcapture.Intent, source certcapture.Source) error {
	e := j.prepareCertificate(ctx, i, source, func(tx *sql.Tx, fresh bool) error {
		a, e := j.checkAttempt(ctx, tx, id)
		if e != nil || a.State != "running" || position < 0 || position >= len(a.Items) {
			return ErrCertificateAttempt
		}
		item := a.Items[position]
		raw, e := json.Marshal(item.Requirements)
		if e != nil || string(raw) != j.requirements || item.Selection != i.Metadata().Selection {
			return ErrCertificateAttempt
		}
		if item.OperationID == i.Metadata().OperationID {
			return nil
		}
		if !fresh || item.OperationID != "" {
			return ErrCertificateAttempt
		}
		_, e = tx.ExecContext(ctx, `INSERT INTO certificate_attempt_items(attempt_id,position,operation_id) VALUES (?,?,?)`, id, position, i.Metadata().OperationID)
		return e
	})
	if e != nil {
		return ErrCertificateAttempt
	}
	return nil
}

func (j *CertificateJournal) FinishCertificateAttempt(ctx context.Context, id string) (CertificateAttempt, error) {
	e := j.store.certificateTx(ctx, func(tx *sql.Tx) error {
		a, e := j.checkAttempt(ctx, tx, id)
		if e != nil {
			return e
		}
		if a.State != "running" {
			return nil
		}
		state := "captured"
		for _, item := range a.Items {
			if !item.Published {
				state = "incomplete"
				break
			}
		}
		return certificateCAS(tx.ExecContext(ctx, `UPDATE certificate_attempts SET state=?,finished_at=? WHERE id=? AND state='running'`, state, now(), id))
	})
	if e != nil {
		return CertificateAttempt{}, ErrCertificateAttempt
	}
	return j.store.GetCertificateAttempt(ctx, id)
}

// InterruptCertificateAttemptOffline requires all writers and rotation stopped.
// It preserves every artifact and remote obligation; it never declares success.
func (s *Store) InterruptCertificateAttemptOffline(ctx context.Context, id string) error {
	e := s.certificateTx(ctx, func(tx *sql.Tx) error {
		a, e := readCertificateAttempt(ctx, tx, id)
		if e != nil {
			return e
		}
		var live int
		if e = tx.QueryRowContext(ctx, `SELECT count(*) FROM device_locks WHERE device_id=? AND expires_at>?`, a.Binding.DeviceID, now()).Scan(&live); e != nil || live != 0 {
			return ErrCertificateAttempt
		}
		if a.State != "running" {
			return nil
		}
		return certificateCAS(tx.ExecContext(ctx, `UPDATE certificate_attempts SET state='incomplete',finished_at=? WHERE id=? AND state='running'`, now(), id))
	})
	if e != nil {
		return ErrCertificateAttempt
	}
	return nil
}

func certificateAttemptAllowsPublication(ctx context.Context, tx *sql.Tx, id string) error {
	var blocked int
	e := tx.QueryRowContext(ctx, `SELECT count(*) FROM certificate_attempt_items i JOIN certificate_attempts a ON a.id=i.attempt_id WHERE i.operation_id=? AND a.state<>'running'`, id).Scan(&blocked)
	if e != nil || blocked != 0 {
		return ErrCertificateAttempt
	}
	return nil
}
