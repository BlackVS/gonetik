package recoveryexport

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/BlackVS/gonetik/internal/certcapture"
	"github.com/BlackVS/gonetik/internal/certcontainer"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

type validationManifestV2 struct {
	Version         int       `json:"version"`
	CreatedAt       time.Time `json:"created_at"`
	ProducerVersion string    `json:"producer_version"`
	Selection       struct {
		Ordinary       *manifestOrdinarySelection `json:"ordinary"`
		CertificateIDs []string                   `json:"certificate_ids"`
	} `json:"selection"`
	Devices      []manifestDevice      `json:"devices"`
	Artifacts    []manifestArtifact    `json:"artifacts"`
	Certificates []manifestCertificate `json:"certificates"`
}

func validateArchiveIndexes(ctx context.Context, raw, passwords, secrets []byte, members map[string]validatedMember, bodies map[string][]byte, l ValidationLimits) (int, int, error) {
	var version struct {
		Version int `json:"version"`
	}
	if json.Unmarshal(raw, &version) != nil {
		return 0, 0, errInvalidArchive
	}
	if version.Version == 1 {
		if _, ok := members["secrets.json"]; ok || len(bodies) > 0 {
			return 0, 0, errInvalidArchive
		}
		return validateIndexes(raw, passwords, members, l.Members)
	}
	if version.Version != 2 {
		return 0, 0, errInvalidArchive
	}
	if _, ok := members["passwords.json"]; ok {
		return 0, 0, errInvalidArchive
	}
	var m validationManifestV2
	if !decodeCertificateJSON(raw, &m) || !validArchiveTime(m.CreatedAt) || m.ProducerVersion == "" || m.Devices == nil || m.Artifacts == nil || len(m.Certificates) == 0 || len(m.Certificates) > 64 || len(m.Certificates) != len(m.Selection.CertificateIDs) || len(bodies) != len(m.Certificates) {
		return 0, 0, errInvalidArchive
	}
	entries, err := decodeValidationSecrets(secrets)
	if err != nil || !validSecretMappings(m.Artifacts, m.Certificates, entries) {
		return 0, 0, errInvalidArchive
	}
	expected := len(m.Artifacts) + len(m.Certificates) + 1
	if secrets != nil {
		expected++
	}
	if len(members) != expected {
		return 0, 0, errInvalidArchive
	}
	bindings := map[certcapture.Binding]bool{}
	if m.Selection.Ordinary == nil {
		if len(m.Devices) != 0 || len(m.Artifacts) != 0 {
			return 0, 0, errInvalidArchive
		}
	} else {
		ordinary := validationManifest{Version: 1, CreatedAt: m.CreatedAt, ProducerVersion: m.ProducerVersion, Devices: m.Devices, Artifacts: m.Artifacts}
		ordinary.Selection.AllDevices = m.Selection.Ordinary.AllDevices
		ordinary.Selection.DeviceIDs = m.Selection.Ordinary.DeviceIDs
		ordinary.Selection.Kinds = m.Selection.Ordinary.Kinds
		selected := map[string]validatedMember{"manifest.json": members["manifest.json"]}
		for _, a := range m.Artifacts {
			selected[a.Path] = members[a.Path]
		}
		var binaryPasswords []archivePassword
		for _, entry := range entries {
			if b, ok := entry.(binaryRecoverySecret); ok {
				binaryPasswords = append(binaryPasswords, archivePassword{b.DeviceID, b.BackupID, b.Path, b.Value})
			}
		}
		var index []byte
		if len(binaryPasswords) > 0 {
			index, _ = json.Marshal(struct {
				Version int               `json:"version"`
				Backups []archivePassword `json:"backups"`
			}{1, binaryPasswords})
			selected["passwords.json"] = validatedMember{}
		}
		if _, _, err = validateOrdinaryIndexes(ordinary, index, selected, l.Members); err != nil {
			return 0, 0, err
		}
		for _, d := range m.Devices {
			bindings[certcapture.Binding{DeviceID: d.ID, InstanceID: d.InstanceID}] = true
		}
	}
	certificatePasswords := map[string]string{}
	for _, entry := range entries {
		if c, ok := entry.(certificateRecoverySecret); ok {
			certificatePasswords[c.OperationID] = c.Value
		}
	}
	for i, c := range m.Certificates {
		if err := ctx.Err(); err != nil {
			return 0, 0, err
		}
		if c.OperationID != m.Selection.CertificateIDs[i] || !hexSize(c.OperationID, 16) || (i > 0 && c.OperationID <= m.Certificates[i-1].OperationID) || c.Path != fmt.Sprintf("certificates/%d.p12", i+1) {
			return 0, 0, errInvalidArchive
		}
		member, ok := members[c.Path]
		if !ok || member.size != int64(c.SizeBytes) || member.hash != c.SHA256 {
			return 0, 0, errInvalidArchive
		}
		if err = validateCertificateRecord(c, bodies[c.Path], certificatePasswords[c.OperationID], l.CertificateBytes); err != nil {
			return 0, 0, err
		}
		bindings[certcapture.Binding{DeviceID: c.DeviceID, InstanceID: c.DeviceInstanceID}] = true
	}
	return len(bindings), len(m.Artifacts) + len(m.Certificates), nil
}

func decodeValidationSecrets(raw []byte) ([]recoverySecret, error) {
	if raw == nil {
		return nil, nil
	}
	var index struct {
		Version int               `json:"version"`
		Entries []json.RawMessage `json:"entries"`
	}
	if !decodeCertificateJSON(raw, &index) || index.Version != 2 || len(index.Entries) == 0 {
		return nil, errInvalidArchive
	}
	entries := make([]recoverySecret, 0, len(index.Entries))
	for _, raw := range index.Entries {
		var header struct {
			Kind string `json:"kind"`
		}
		if json.Unmarshal(raw, &header) != nil {
			return nil, errInvalidArchive
		}
		switch header.Kind {
		case binarySecretKind:
			var entry binaryRecoverySecret
			if !decodeCertificateJSON(raw, &entry) {
				return nil, errInvalidArchive
			}
			entries = append(entries, entry)
		case certificateSecretKind:
			var entry certificateRecoverySecret
			if !decodeCertificateJSON(raw, &entry) {
				return nil, errInvalidArchive
			}
			entries = append(entries, entry)
		default:
			return nil, errInvalidArchive
		}
	}
	return entries, nil
}

func validateCertificateRecord(c manifestCertificate, body []byte, password string, limit int64) error {
	metadata, _ := json.Marshal(c)
	if len(metadata) > 1<<20 || c.DeviceID <= 0 || !hexSize(c.DeviceInstanceID, 16) || !hexSize(c.Selected.SHA256, 32) || !validArchiveTime(c.CreatedAt) || !validArchiveTime(c.VerifiedAt) || !validArchiveTime(c.PublishedAt) {
		return errInvalidArchive
	}
	a := CertificateArtifact{OperationID: c.OperationID, Path: c.Path, Binding: certcapture.Binding{DeviceID: c.DeviceID, InstanceID: c.DeviceInstanceID}, Detached: c.Detached, CreatedAt: c.CreatedAt, VerifiedAt: c.VerifiedAt, PublishedAt: c.PublishedAt}
	decoded, _ := hex.DecodeString(c.Selected.SHA256)
	copy(a.Selection.SHA256[:], decoded)
	switch c.Mode {
	case "public_only":
		a.Selection.Mode = certcontainer.PublicOnly
		if c.AllowPrivateCA {
			return errInvalidArchive
		}
	case "private_key_required":
		a.Selection.Mode = certcontainer.PrivateKeyRequired
	default:
		return errInvalidArchive
	}
	a.Selection.AllowPrivateCA = c.AllowPrivateCA
	s := c.Source
	a.Source = certcapture.Source{OSVersion: s.OSVersion, CertificateID: s.CertificateID, Name: s.Name, PinnedHostKey: s.PinnedHostKey, PrivateKey: s.PrivateKey, SmartCardKey: s.SmartCardKey, Trusted: s.Trusted, TrustStore: s.TrustStore}
	switch s.Authority {
	case "unknown":
		a.Source.Authority = certcapture.AuthorityUnknown
	case "no":
		a.Source.Authority = certcapture.AuthorityNo
	case "yes":
		a.Source.Authority = certcapture.AuthorityYes
	default:
		return errInvalidArchive
	}
	q := c.Requirements
	a.Requirements = sqlite.CertificateRequirements{ChainKnown: q.ChainKnown, ChainSHA256: q.ChainSHA256, ServicesKnown: q.ServicesKnown, Services: q.Services}
	if !validRecoverySource(a.Source) || !validRecoveryRequirements(a.Requirements) || (a.Selection.Mode == certcontainer.PrivateKeyRequired && a.Source.Authority == certcapture.AuthorityYes && !a.Selection.AllowPrivateCA) {
		return errInvalidArchive
	}
	if c.Attempt != nil {
		p := c.Attempt
		if !hexSize(p.ID, 16) || (p.State != "running" && p.State != "captured" && p.State != "incomplete") || p.SelectionCount < 1 || p.SelectionCount > 64 || p.Position < 0 || p.Position >= p.SelectionCount {
			return errInvalidArchive
		}
		a.Attempt = &CertificateAttempt{ID: p.ID, State: p.State, Position: p.Position, SelectionCount: p.SelectionCount}
	}
	var err error
	a.Report, err = certcontainer.Verify(body, password, a.Selection.SHA256, a.Selection.Mode)
	if err != nil || !validRecoveryReport(a.Report, a.Selection, limit) || !reflect.DeepEqual(certificateForManifest(a), c) {
		return errInvalidArchive
	}
	return nil
}

func validCertificatePath(path string) bool {
	return strings.HasPrefix(path, "certificates/") && strings.HasSuffix(path, ".p12") && positiveDecimal(strings.TrimSuffix(strings.TrimPrefix(path, "certificates/"), ".p12"))
}
