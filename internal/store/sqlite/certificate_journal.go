package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/BlackVS/gonetik/internal/certcapture"
	"github.com/BlackVS/gonetik/internal/certcontainer"
	"github.com/BlackVS/gonetik/internal/secret"
	"golang.org/x/crypto/ssh"
)

var (
	ErrCertificateJournal  = errors.New("certificate journal operation failed")
	ErrCertificateLease    = errors.New("certificate journal lease or device binding is unavailable")
	ErrCertificateConflict = errors.New("certificate journal checkpoint conflicts with durable state")
)

// Known empty requirements use true with an empty slice; false means unknown.
type CertificateRequirements struct {
	ChainKnown    bool
	ChainSHA256   []string
	ServicesKnown bool
	Services      []string
}

// CertificateJournal grants no device lease and performs no network or blob I/O.
// Construct it with the caller's existing lease owner and recorded bare SSH key.
type CertificateJournal struct {
	store        *Store
	binding      certcapture.Binding
	owner, pin   string
	box          *secret.Box
	requirements string
	mu           sync.Mutex
	live         map[string]*certcapture.Intent
}

var _ certcapture.Journal = (*CertificateJournal)(nil)

func certificateHex(s string, n int) bool {
	if len(s) != n || strings.ToLower(s) != s {
		return false
	}
	_, e := hex.DecodeString(s)
	return e == nil
}
func certificateText(s string, max int, empty bool) bool {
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
func certificatePin(s string) (string, error) {
	if len(s) > 16<<10 {
		return "", ErrCertificateJournal
	}
	k, _, opts, rest, e := ssh.ParseAuthorizedKey([]byte(s))
	if e != nil || len(opts) != 0 || strings.TrimSpace(string(rest)) != "" {
		return "", ErrCertificateJournal
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))), nil
}
func (s *Store) NewCertificateJournal(binding certcapture.Binding, owner, pin string, box *secret.Box, requirements CertificateRequirements) (*CertificateJournal, error) {
	canonical, e := certificatePin(pin)
	if e != nil || box == nil || binding.DeviceID < 1 || !certificateHex(binding.InstanceID, 32) || !certificateText(owner, 256, false) {
		return nil, ErrCertificateJournal
	}
	if (!requirements.ChainKnown && len(requirements.ChainSHA256) > 0) || (!requirements.ServicesKnown && len(requirements.Services) > 0) || len(requirements.ChainSHA256) > 512 || len(requirements.Services) > 512 {
		return nil, ErrCertificateJournal
	}
	seen := map[string]bool{}
	for _, v := range requirements.ChainSHA256 {
		if !certificateHex(v, 64) || seen[v] {
			return nil, ErrCertificateJournal
		}
		seen[v] = true
	}
	seen = map[string]bool{}
	for _, v := range requirements.Services {
		if !certificateText(v, 256, false) || seen[v] {
			return nil, ErrCertificateJournal
		}
		seen[v] = true
	}
	raw, e := json.Marshal(requirements)
	if e != nil {
		return nil, ErrCertificateJournal
	}
	return &CertificateJournal{store: s, binding: binding, owner: owner, pin: canonical, box: box, requirements: string(raw), live: map[string]*certcapture.Intent{}}, nil
}

type certificateQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func (j *CertificateJournal) checkLease(ctx context.Context, q certificateQuerier, b certcapture.Binding) error {
	if b != j.binding {
		return ErrCertificateLease
	}
	var instance, pin, expires string
	e := q.QueryRowContext(ctx, `SELECT d.instance_id,k.public_key,l.expires_at FROM devices d
	 JOIN known_hosts k ON k.device_id=d.id JOIN device_locks l ON l.device_id=d.id
	 WHERE d.id=? AND l.owner=?`, b.DeviceID, j.owner).Scan(&instance, &pin, &expires)
	t, eTime := time.Parse(time.RFC3339, expires)
	canonical, ePin := certificatePin(pin)
	if e != nil || eTime != nil || ePin != nil || instance != b.InstanceID || canonical != j.pin || !time.Now().Before(t) {
		return ErrCertificateLease
	}
	return nil
}
func (j *CertificateJournal) CheckLease(ctx context.Context, b certcapture.Binding) error {
	return j.checkLease(ctx, j.store.db, b)
}

// FULL is selected before BEGIN, while this connection is exclusively held.
// Retaining the stronger setting avoids restoring it after a commit failure.
func (s *Store) certificateTx(ctx context.Context, f func(*sql.Tx) error) error {
	c, e := s.db.Conn(ctx)
	if e != nil {
		return ErrCertificateJournal
	}
	defer c.Close()
	if _, e = c.ExecContext(ctx, `PRAGMA synchronous=FULL`); e != nil {
		return ErrCertificateJournal
	}
	tx, e := c.BeginTx(ctx, nil)
	if e != nil {
		return ErrCertificateJournal
	}
	defer tx.Rollback()
	if e = f(tx); e != nil {
		return e
	}
	if tx.Commit() != nil {
		return ErrCertificateJournal
	}
	return nil
}
func certificateCAS(result sql.Result, e error) error {
	if e != nil {
		return ErrCertificateJournal
	}
	n, e := result.RowsAffected()
	if e != nil {
		return ErrCertificateJournal
	}
	if n != 1 {
		return ErrCertificateConflict
	}
	return nil
}
func validCertificateSource(s certcapture.Source) bool {
	if !certificateText(s.OSVersion, 256, false) || !strings.HasPrefix(s.OSVersion, "7.") || !certificateText(s.CertificateID, 4096, false) || !certificateText(s.Name, 4096, true) || s.Authority > certcapture.AuthorityYes || len(s.TrustStore) > 512 {
		return false
	}
	p, e := certificatePin(s.PinnedHostKey)
	if e != nil || p != s.PinnedHostKey {
		return false
	}
	for _, v := range s.TrustStore {
		if !certificateText(v, 256, false) {
			return false
		}
	}
	return true
}
func (j *CertificateJournal) Prepare(ctx context.Context, i *certcapture.Intent, source certcapture.Source) error {
	return j.prepareCertificate(ctx, i, source, nil)
}
func (j *CertificateJournal) prepareCertificate(ctx context.Context, i *certcapture.Intent, source certcapture.Source, link func(*sql.Tx, bool) error) error {
	password, e := i.Password()
	if e != nil {
		return ErrCertificateJournal
	}
	m := i.Metadata()
	if m.Binding != j.binding || !validCertificateSource(source) || source.PinnedHostKey != j.pin {
		return ErrCertificateConflict
	}
	raw, e := json.Marshal(source)
	if e != nil {
		return ErrCertificateJournal
	}
	var sealed []byte
	if m.Selection.Mode == certcontainer.PrivateKeyRequired {
		aad, e := i.PasswordAAD()
		if e != nil {
			return ErrCertificateJournal
		}
		sealed, e = j.box.Seal([]byte(password), aad)
		if e != nil {
			return ErrCertificateJournal
		}
	}
	e = j.store.certificateTx(ctx, func(tx *sql.Tx) error {
		if e := j.checkLease(ctx, tx, m.Binding); e != nil {
			return e
		}
		var oldSource, oldRequirements, state string
		var oldPassword []byte
		e := tx.QueryRowContext(ctx, `SELECT source_json,requirements_json,password_sealed,state FROM certificate_captures WHERE operation_id=?`, m.OperationID).Scan(&oldSource, &oldRequirements, &oldPassword, &state)
		if e == nil {
			old, e := readCertificateCapture(ctx, tx, m.OperationID)
			if e != nil || old.Metadata != m || oldSource != string(raw) || oldRequirements != j.requirements || state != "prepared" {
				return ErrCertificateConflict
			}
			if password != "" {
				plain, e := j.box.Open(oldPassword, secret.CertificateCapturePasswordAAD(m.Binding.DeviceID, m.Binding.InstanceID, m.OperationID))
				if e != nil || !bytes.Equal(plain, []byte(password)) {
					return ErrCertificateConflict
				}
			} else if oldPassword != nil {
				return ErrCertificateConflict
			}
			if link != nil {
				return link(tx, false)
			}
			return nil
		}
		if !errors.Is(e, sql.ErrNoRows) {
			return ErrCertificateJournal
		}
		now := now()
		_, e = tx.ExecContext(ctx, `INSERT INTO certificate_captures
		(operation_id,device_id,device_id_at_capture,device_instance_id,blob_id,selected_sha256,mode,allow_private_ca,source_json,requirements_json,password_sealed,created_at,updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`, m.OperationID, m.Binding.DeviceID, m.Binding.DeviceID, m.Binding.InstanceID, m.BlobID, m.Selection.SHA256[:], m.Selection.Mode, m.Selection.AllowPrivateCA, string(raw), j.requirements, sealed, now, now)
		if e != nil {
			return ErrCertificateJournal
		}
		roles := map[certcapture.Role]string{certcapture.ArtifactFile: m.ArtifactName}
		if m.ProbeName != "" {
			roles[certcapture.Probe] = m.ProbeName
		}
		for role, name := range roles {
			if _, e = tx.ExecContext(ctx, `INSERT INTO certificate_capture_files (operation_id,role,name,updated_at) VALUES (?,?,?,?)`, m.OperationID, role, name, now); e != nil {
				return ErrCertificateJournal
			}
		}
		if link != nil {
			return link(tx, true)
		}
		return nil
	})
	if e == nil {
		j.mu.Lock()
		j.live[m.OperationID] = i
		j.mu.Unlock()
	}
	return e
}
func (j *CertificateJournal) liveIntent(id string) *certcapture.Intent {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.live[id]
}
func (j *CertificateJournal) capture(ctx context.Context, tx *sql.Tx, id string) (CertificateCapture, error) {
	c, e := readCertificateCapture(ctx, tx, id)
	if e != nil {
		return c, e
	}
	if c.Metadata.Binding != j.binding || c.CurrentDeviceID == nil || *c.CurrentDeviceID != j.binding.DeviceID || c.Source.PinnedHostKey != j.pin {
		return c, ErrCertificateLease
	}
	if e = j.checkLease(ctx, tx, c.Metadata.Binding); e != nil {
		return c, e
	}
	return c, nil
}
func (j *CertificateJournal) Observe(ctx context.Context, r certcapture.FileReceipt) error {
	return j.store.certificateTx(ctx, func(tx *sql.Tx) error {
		c, e := j.capture(ctx, tx, r.OperationID)
		if e != nil {
			return e
		}
		f, e := readCertificateFile(ctx, tx, r.OperationID, r.Role)
		if e != nil {
			return e
		}
		if f.Receipt != nil {
			if *f.Receipt == r {
				return nil
			}
			return ErrCertificateConflict
		}
		i := j.liveIntent(r.OperationID)
		if c.State != "prepared" || f.Cleanup != certcapture.CleanupPending || i == nil || i.Metadata() != c.Metadata || i.ValidateReceipt(r) != nil || r.Name != f.Name {
			return ErrCertificateConflict
		}
		return certificateCAS(tx.ExecContext(ctx, `UPDATE certificate_capture_files SET router_id=?,size_bytes=?,sha256=?,observed_at=?,updated_at=?,revision=revision+1
		 WHERE operation_id=? AND role=? AND revision=? AND router_id IS NULL`, r.RouterID, r.Size, r.SHA256[:], now(), now(), r.OperationID, r.Role, f.Revision))
	})
}
func (j *CertificateJournal) RecordCleanup(ctx context.Context, id string, role certcapture.Role, state certcapture.Cleanup) error {
	if state != certcapture.CleanupPending && state != certcapture.CleanupRemoved && state != certcapture.CleanupAbsent && state != certcapture.CleanupChanged {
		return ErrCertificateConflict
	}
	return j.store.certificateTx(ctx, func(tx *sql.Tx) error {
		if _, e := j.capture(ctx, tx, id); e != nil {
			return e
		}
		f, e := readCertificateFile(ctx, tx, id, role)
		if e != nil {
			return e
		}
		if f.Cleanup == state {
			return nil
		}
		if f.Cleanup != certcapture.CleanupPending || (state == certcapture.CleanupRemoved && f.Receipt == nil) || (state == certcapture.CleanupAbsent && f.Receipt == nil && j.liveIntent(id) == nil) {
			return ErrCertificateConflict
		}
		return certificateCAS(tx.ExecContext(ctx, `UPDATE certificate_capture_files SET cleanup_state=?,updated_at=?,revision=revision+1 WHERE operation_id=? AND role=? AND revision=? AND cleanup_state='pending'`, state, now(), id, role, f.Revision))
	})
}

// RecordVerified is for the future coordinator after CaptureCertificate has
// succeeded and rechecked its source. It does not publish a usable backup.
func (j *CertificateJournal) RecordVerified(ctx context.Context, a *certcapture.Artifact) error {
	if _, e := a.Reader(); e != nil {
		return ErrCertificateConflict
	}
	m, r := a.Metadata(), a.Report()
	raw, e := json.Marshal(r)
	if e != nil {
		return ErrCertificateJournal
	}
	return j.store.certificateTx(ctx, func(tx *sql.Tx) error {
		c, e := j.capture(ctx, tx, m.OperationID)
		if e != nil {
			return e
		}
		if c.Metadata != m {
			return ErrCertificateConflict
		}
		f, e := readCertificateFile(ctx, tx, m.OperationID, certcapture.ArtifactFile)
		if e != nil {
			return e
		}
		if f.Receipt == nil || f.Receipt.Size != int64(r.SizeBytes) || f.Receipt.SHA256 != r.SHA256 {
			return ErrCertificateConflict
		}
		if c.State == "verified" && c.Report != nil {
			old, _ := json.Marshal(c.Report)
			if bytes.Equal(old, raw) {
				return nil
			}
		}
		if c.State != "prepared" {
			return ErrCertificateConflict
		}
		return certificateCAS(tx.ExecContext(ctx, `UPDATE certificate_captures SET state='verified',report_json=?,verified_at=?,updated_at=?,revision=revision+1 WHERE operation_id=? AND state='prepared' AND revision=?`, string(raw), now(), now(), m.OperationID, c.Revision))
	})
}
func (j *CertificateJournal) RecordFailure(ctx context.Context, id, stage string) error {
	if stage != "capture" && stage != "verify" && stage != "publication" && stage != "interrupted" {
		return ErrCertificateConflict
	}
	return j.store.certificateTx(ctx, func(tx *sql.Tx) error {
		c, e := j.capture(ctx, tx, id)
		if e != nil {
			return e
		}
		if c.State == "failed" && c.FailureStage == stage {
			return nil
		}
		if c.State != "prepared" && c.State != "verified" {
			return ErrCertificateConflict
		}
		if e = certificateCAS(tx.ExecContext(ctx, `UPDATE certificate_captures SET state='failed',failure_stage=?,updated_at=?,revision=revision+1 WHERE operation_id=? AND revision=? AND state IN ('prepared','verified')`, stage, now(), id, c.Revision)); e != nil {
			return e
		}
		if _, e = tx.ExecContext(ctx, `INSERT INTO certificate_blob_deletions (blob_id,queued_at) VALUES (?,?) ON CONFLICT(blob_id) DO NOTHING`, c.Metadata.BlobID, now()); e != nil {
			return ErrCertificateJournal
		}
		return nil
	})
}
