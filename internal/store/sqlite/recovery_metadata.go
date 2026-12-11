package sqlite

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"path"
	"strings"
	"unicode/utf8"

	"github.com/BlackVS/gonetik/internal/certcapture"
	"github.com/BlackVS/gonetik/internal/certcontainer"
)

// Recovery metadata is copied from the validated archive. Original identities
// are provenance and never become live inventory keys.
type RecoveryDevice struct {
	ID                                          string
	OriginalID                                  int64
	InstanceID, Name, Address, Board, OSVersion string
	Association                                 RecoveryAssociation
}

type RecoveryAssociation struct {
	DeviceID             int64
	InstanceID           string
	MismatchAcknowledged bool
}

type RecoveryCertificate struct {
	OperationID, InstanceID            string
	DeviceID                           int64
	Detached                           bool
	CreatedAt, VerifiedAt, PublishedAt string
	Selection                          certcapture.Selection
	Report                             certcontainer.Report
	Source                             certcapture.Source
	Requirements                       CertificateRequirements
	Attempt                            *RecoveryCertificateAttempt
}

type RecoveryCertificateAttempt struct {
	ID, State                string
	Position, SelectionCount int
}

type RecoveryArtifact struct {
	ID, DeviceID, Member, Kind, BlobID                 string
	OriginalID                                         int64
	Bytes                                              int64
	SHA256, CanonSHA256, OSVersion, TakenAt, CheckedAt string
	Certificate                                        *RecoveryCertificate
}

type RecoverySource struct {
	Kind, Endpoint, Region, Bucket, Key, Version string
}

// RecoveryCatalog contains public, bounded metadata only. Passwords are passed
// separately, sealed with their complete binding, and excluded from previews.
type RecoveryCatalog struct {
	Format      int
	Devices     []RecoveryDevice
	Artifacts   []RecoveryArtifact
	Sources     []RecoverySource
	Preparation *RecoveryPreparationContext
}

// RecoveryPreparationContext records the measured archive and enforced budgets
// in the immutable preview, without retaining the input path or private key.
type RecoveryPreparationContext struct {
	ArchiveDevices, OmittedDevices                                    int
	CreatedAt, ProducerVersion                                        string
	ArchiveArtifacts, OmittedArtifacts                                int
	EncryptedBytes, EncryptedBudget, DeadlineNanoseconds              int64
	CiphertextLimit, PayloadLimit, IndexLimit, TextLimit, BinaryLimit int64
	CertificateLimit, CertificateTotalLimit                           int64
	MemberLimit                                                       int
}

func recoveryText(s string, limit int) bool {
	return len(s) <= limit && utf8.ValidString(s) && !strings.ContainsRune(s, 0)
}

func validateRecoverySource(source RecoverySource) bool {
	if source.Kind == "local" {
		return source.Endpoint == "" && source.Region == "" && source.Bucket == "" && source.Key == "" && source.Version == ""
	}
	if source.Kind != "s3-asserted" && source.Kind != "s3-receipt" {
		return false
	}
	u, err := url.Parse(source.Endpoint)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" &&
		recoveryText(source.Endpoint, 2048) && source.Region != "" && recoveryText(source.Region, 128) &&
		source.Bucket != "" && recoveryText(source.Bucket, 256) && source.Key != "" && recoveryText(source.Key, 1024) &&
		source.Version != "" && source.Version != "null" && recoveryText(source.Version, 2048)
}

func validateRecoveryCatalog(c RecoveryCatalog) error {
	if p := c.Preparation; p != nil && (!recoveryText(p.ProducerVersion, 4096) || p.ProducerVersion == "" || !recoveryText(p.CreatedAt, 128) || p.CreatedAt == "") {
		return ErrRecoveryIntegrity
	}
	if (c.Format != 1 && c.Format != 2) || len(c.Devices) == 0 || len(c.Devices) > 4096 || len(c.Artifacts) == 0 || len(c.Artifacts) > 4096 || len(c.Sources) == 0 || len(c.Sources) > 100 {
		return ErrRecoveryIntegrity
	}
	devices := map[string]RecoveryDevice{}
	bindings := map[string]bool{}
	for _, d := range c.Devices {
		bindingBytes, _ := json.Marshal([]any{d.OriginalID, d.InstanceID})
		binding := string(bindingBytes)
		if !certificateHex(d.ID, 32) || d.OriginalID < 1 || !certificateHex(d.InstanceID, 32) || devices[d.ID].ID != "" || bindings[binding] ||
			!recoveryText(d.Name, 4096) || !recoveryText(d.Address, 4096) || !recoveryText(d.Board, 4096) || !recoveryText(d.OSVersion, 4096) {
			return ErrRecoveryIntegrity
		}
		a := d.Association
		if a.DeviceID < 0 || (a.DeviceID == 0 && (a.InstanceID != "" || a.MismatchAcknowledged)) || (a.DeviceID > 0 && (!certificateHex(a.InstanceID, 32) || (a.InstanceID != d.InstanceID && !a.MismatchAcknowledged))) {
			return ErrRecoveryIntegrity
		}
		devices[d.ID] = d
		bindings[binding] = true
	}
	ids, members, files := map[string]bool{}, map[string]bool{}, map[string]bool{}
	usedDevices := map[string]bool{}
	var total int64
	for _, a := range c.Artifacts {
		if !certificateHex(a.ID, 32) || !certificateHex(a.BlobID, 32) || devices[a.DeviceID].ID == "" || ids[a.ID] || members[a.Member] || files[a.BlobID] ||
			!recoveryText(a.Member, 1024) || a.Member == "" || path.Clean(a.Member) != a.Member || strings.HasPrefix(a.Member, "/") || strings.Contains(a.Member, "\\") || strings.Contains(a.Member, "..") ||
			!certificateHex(a.SHA256, 64) || (a.CanonSHA256 != "" && !certificateHex(a.CanonSHA256, 64)) || a.Bytes < 0 || a.Bytes > 256<<20 ||
			!recoveryText(a.OSVersion, 4096) || !recoveryText(a.TakenAt, 128) || !recoveryText(a.CheckedAt, 128) {
			return ErrRecoveryIntegrity
		}
		switch a.Kind {
		case "plain", "sensitive":
			if a.Bytes > 32<<20 || a.OriginalID < 1 || a.Certificate != nil {
				return ErrRecoveryIntegrity
			}
		case "binary":
			if a.OriginalID < 1 || a.Certificate != nil {
				return ErrRecoveryIntegrity
			}
		case "certificate":
			v := a.Certificate
			d := devices[a.DeviceID]
			if c.Format != 2 || v == nil || !certificateHex(v.OperationID, 32) || v.DeviceID != d.OriginalID || v.InstanceID != d.InstanceID || int64(v.Report.SizeBytes) != a.Bytes || hex.EncodeToString(v.Report.SHA256[:]) != a.SHA256 {
				return ErrRecoveryIntegrity
			}
		default:
			return ErrRecoveryIntegrity
		}
		total += a.Bytes
		usedDevices[a.DeviceID] = true
		ids[a.ID], members[a.Member], files[a.BlobID] = true, true, true
	}
	if total > 8<<30 || len(usedDevices) != len(devices) {
		return ErrRecoveryIntegrity
	}
	for _, source := range c.Sources {
		if !validateRecoverySource(source) {
			return ErrRecoveryIntegrity
		}
	}
	return nil
}

func recoveryJSON(v any, limit int) (string, error) {
	b, e := json.Marshal(v)
	if e != nil || len(b) > limit {
		return "", ErrRecoveryIntegrity
	}
	return string(b), nil
}

func checkRecoveryAssociations(ctx context.Context, tx *sql.Tx, devices []RecoveryDevice) error {
	for _, d := range devices {
		if d.Association.DeviceID == 0 {
			continue
		}
		var instance string
		err := tx.QueryRowContext(ctx, `SELECT instance_id FROM devices WHERE id=?`, d.Association.DeviceID).Scan(&instance)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && instance != d.Association.InstanceID) {
			return ErrRecoveryConflict
		}
		if err != nil {
			return ErrRecoveryStorage
		}
	}
	return nil
}

func insertRecoveryCatalog(ctx context.Context, tx *sql.Tx, id string, c RecoveryCatalog, sealed map[string][]byte) error {
	encoded, e := recoveryJSON(c, 16<<20)
	if e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO recovery_catalog VALUES(?,?,?)`, id, c.Format, encoded); e != nil {
		return ErrRecoveryStorage
	}
	for _, d := range c.Devices {
		metadata, e := recoveryJSON(d, 65536)
		if e != nil {
			return e
		}
		if _, e = tx.ExecContext(ctx, `INSERT INTO recovery_devices VALUES(?,?,?,?,?)`, d.ID, id, d.OriginalID, d.InstanceID, metadata); e != nil {
			return ErrRecoveryStorage
		}
		// Association proposals stay frozen in the catalog until commit. A deleted
		// target must invalidate the confirmation, not silently clear the proposal.
	}
	for _, a := range c.Artifacts {
		var state, digest string
		var size int64
		e := tx.QueryRowContext(ctx, `SELECT state,bytes,sha256 FROM recovery_files WHERE operation_id=? AND blob_id=?`, id, a.BlobID).Scan(&state, &size, &digest)
		if e != nil || state != "staged" || size != a.Bytes || digest != a.SHA256 {
			return ErrRecoveryIntegrity
		}
		metadata, e := recoveryJSON(a, 1<<20)
		if e != nil {
			return e
		}
		if _, e = tx.ExecContext(ctx, `INSERT INTO recovery_artifacts VALUES(?,?,?,?,?,?,?)`, a.ID, id, a.DeviceID, a.Member, a.Kind, a.BlobID, metadata); e != nil {
			return ErrRecoveryStorage
		}
		if kind := recoverySecretKind(a.Kind); kind != "" {
			if _, e = tx.ExecContext(ctx, `INSERT INTO recovery_secrets VALUES(?,?,?)`, a.ID, kind, sealed[a.ID]); e != nil {
				return ErrRecoveryStorage
			}
		}
	}
	for _, source := range c.Sources {
		if e := insertRecoverySource(ctx, tx, id, source); e != nil {
			return e
		}
	}
	return nil
}

func insertRecoverySource(ctx context.Context, tx *sql.Tx, id string, source RecoverySource) error {
	if !validateRecoverySource(source) {
		return ErrRecoveryIntegrity
	}
	encoded, e := recoveryJSON(source, 16384)
	if e != nil {
		return e
	}
	hash := sha256.Sum256([]byte(encoded))
	_, e = tx.ExecContext(ctx, `INSERT OR IGNORE INTO recovery_sources VALUES(?,?,?)`, id, hex.EncodeToString(hash[:]), encoded)
	if e != nil {
		return ErrRecoveryStorage
	}
	return nil
}

func recoverySecretKind(kind string) string {
	switch kind {
	case "binary":
		return "binary-password"
	case "certificate":
		return "certificate-password"
	}
	return ""
}

func readRecoveryCatalog(ctx context.Context, q certificateQuerier, id string) (RecoveryCatalog, error) {
	var encoded string
	err := q.QueryRowContext(ctx, `SELECT metadata FROM recovery_catalog WHERE operation_id=?`, id).Scan(&encoded)
	if errors.Is(err, sql.ErrNoRows) {
		return RecoveryCatalog{}, ErrRecoveryNotFound
	}
	if err != nil {
		return RecoveryCatalog{}, ErrRecoveryStorage
	}
	var c RecoveryCatalog
	if json.Unmarshal([]byte(encoded), &c) != nil || validateRecoveryCatalog(c) != nil {
		return RecoveryCatalog{}, ErrRecoveryIntegrity
	}
	return c, nil
}
