package recoveryexport

import (
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/certcapture"
	"github.com/BlackVS/gonetik/internal/certcontainer"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

// This projection runs only after validateArchiveWithSink has authenticated EOF
// and validated every index and member. It maps the same decoded structures and
// never supplies an alternative archive parser or acceptance path.
func preparedCatalog(indexes validatedIndexes, files map[string]sqlite.RecoveryFile, options PreparationOptions) (sqlite.RecoveryCatalog, map[string][]byte, error) {
	var header struct {
		Version         int       `json:"version"`
		CreatedAt       time.Time `json:"created_at"`
		ProducerVersion string    `json:"producer_version"`
	}
	if json.Unmarshal(indexes.manifest, &header) != nil {
		return sqlite.RecoveryCatalog{}, nil, ErrPreparation
	}
	var devices []manifestDevice
	var artifacts []manifestArtifact
	var certificates []manifestCertificate
	secrets := map[string]string{}
	if header.Version == 1 {
		var manifest validationManifest
		if json.Unmarshal(indexes.manifest, &manifest) != nil {
			return sqlite.RecoveryCatalog{}, nil, ErrPreparation
		}
		devices, artifacts = manifest.Devices, manifest.Artifacts
		if indexes.passwords != nil {
			var passwords struct {
				Backups []archivePassword `json:"backups"`
			}
			if json.Unmarshal(indexes.passwords, &passwords) != nil {
				return sqlite.RecoveryCatalog{}, nil, ErrPreparation
			}
			for _, entry := range passwords.Backups {
				secrets[entry.Path] = entry.Password
			}
		}
	} else {
		var manifest validationManifestV2
		if json.Unmarshal(indexes.manifest, &manifest) != nil {
			return sqlite.RecoveryCatalog{}, nil, ErrPreparation
		}
		devices, artifacts, certificates = manifest.Devices, manifest.Artifacts, manifest.Certificates
		entries, err := decodeValidationSecrets(indexes.secrets)
		if err != nil {
			return sqlite.RecoveryCatalog{}, nil, ErrPreparation
		}
		for _, entry := range entries {
			switch entry := entry.(type) {
			case binaryRecoverySecret:
				secrets[entry.Path] = entry.Value
			case certificateRecoverySecret:
				secrets[entry.Path] = entry.Value
			}
		}
	}
	catalog := sqlite.RecoveryCatalog{Format: header.Version, Sources: []sqlite.RecoverySource{options.Source}, Preparation: &sqlite.RecoveryPreparationContext{CreatedAt: header.CreatedAt.Format(time.RFC3339Nano), ProducerVersion: header.ProducerVersion}}
	passwords := map[string][]byte{}
	originals := map[int64]manifestDevice{}
	for _, d := range devices {
		originals[d.ID] = d
	}
	bindings := map[certcapture.Binding]string{}
	addDevice := func(d manifestDevice) (string, error) {
		binding := certcapture.Binding{DeviceID: d.ID, InstanceID: d.InstanceID}
		if id := bindings[binding]; id != "" {
			return id, nil
		}
		id, err := blob.NewID()
		if err != nil {
			return "", err
		}
		bindings[binding] = id
		catalog.Devices = append(catalog.Devices, sqlite.RecoveryDevice{ID: id, OriginalID: d.ID, InstanceID: d.InstanceID, Name: d.Name, Address: d.Address, Board: d.Board, OSVersion: d.OSVersion, Association: options.Associations[binding]})
		return id, nil
	}
	for _, a := range artifacts {
		f, selected := files[a.Path]
		if !selected {
			continue
		}
		device, err := addDevice(originals[a.DeviceID])
		if err != nil {
			return sqlite.RecoveryCatalog{}, nil, ErrPreparation
		}
		id, err := blob.NewID()
		if err != nil {
			return sqlite.RecoveryCatalog{}, nil, ErrPreparation
		}
		artifact := sqlite.RecoveryArtifact{ID: id, DeviceID: device, Member: a.Path, Kind: string(a.Kind), BlobID: f.BlobID, OriginalID: a.ArtifactID, Bytes: a.SizeBytes, SHA256: a.SHA256, CanonSHA256: a.CanonSHA256, OSVersion: a.OSVersion, TakenAt: a.TakenAt.Format(time.RFC3339Nano)}
		if a.CheckedAt != nil {
			artifact.CheckedAt = a.CheckedAt.Format(time.RFC3339Nano)
		}
		catalog.Artifacts = append(catalog.Artifacts, artifact)
		if a.Kind == Binary {
			passwords[id] = []byte(secrets[a.Path])
		}
	}
	for _, c := range certificates {
		f, selected := files[c.Path]
		if !selected {
			continue
		}
		d := originals[c.DeviceID]
		if d.InstanceID != c.DeviceInstanceID {
			d = manifestDevice{ID: c.DeviceID, InstanceID: c.DeviceInstanceID, OSVersion: c.Source.OSVersion}
		}
		device, err := addDevice(d)
		if err != nil {
			return sqlite.RecoveryCatalog{}, nil, ErrPreparation
		}
		id, err := blob.NewID()
		if err != nil {
			return sqlite.RecoveryCatalog{}, nil, ErrPreparation
		}
		metadata := recoveryCertificateMetadata(c)
		catalog.Artifacts = append(catalog.Artifacts, sqlite.RecoveryArtifact{ID: id, DeviceID: device, Member: c.Path, Kind: "certificate", BlobID: f.BlobID, Bytes: int64(c.SizeBytes), SHA256: c.SHA256, OSVersion: c.Source.OSVersion, Certificate: &metadata})
		// Public-only certificates have a known empty container password.
		passwords[id] = []byte(secrets[c.Path])
	}
	for binding := range options.Associations {
		if bindings[binding] == "" {
			return sqlite.RecoveryCatalog{}, nil, ErrPreparation
		}
	}
	if len(catalog.Artifacts) != len(files) {
		return sqlite.RecoveryCatalog{}, nil, ErrPreparation
	}
	return catalog, passwords, nil
}

func preparedIdentity(m manifestIdentity) certcontainer.Identity {
	var identity certcontainer.Identity
	hash, _ := hex.DecodeString(m.SHA256)
	copy(identity.SHA256[:], hash)
	spki, _ := hex.DecodeString(m.SPKISHA256)
	copy(identity.SPKISHA256[:], spki)
	identity.BasicConstraintsKnown, identity.IsCA, identity.KeyCertSign = m.BasicConstraintsKnown, m.IsCA, m.KeyCertSign
	return identity
}

func recoveryCertificateMetadata(c manifestCertificate) sqlite.RecoveryCertificate {
	mode := certcontainer.PublicOnly
	if c.Mode == "private_key_required" {
		mode = certcontainer.PrivateKeyRequired
	}
	selected := preparedIdentity(c.Selected)
	report := certcontainer.Report{SizeBytes: c.SizeBytes, Selected: selected, HasPrivateKey: c.HasPrivateKey, HasMAC: c.HasMAC}
	digest, _ := hex.DecodeString(c.SHA256)
	copy(report.SHA256[:], digest)
	for _, identity := range c.Others {
		report.Others = append(report.Others, preparedIdentity(identity))
	}
	s := c.Source
	authority := map[string]certcapture.ReportedAuthority{"unknown": certcapture.AuthorityUnknown, "no": certcapture.AuthorityNo, "yes": certcapture.AuthorityYes}[s.Authority]
	metadata := sqlite.RecoveryCertificate{OperationID: c.OperationID, DeviceID: c.DeviceID, InstanceID: c.DeviceInstanceID, Detached: c.Detached, CreatedAt: c.CreatedAt.Format(time.RFC3339Nano), VerifiedAt: c.VerifiedAt.Format(time.RFC3339Nano), PublishedAt: c.PublishedAt.Format(time.RFC3339Nano), Selection: certcapture.Selection{SHA256: selected.SHA256, Mode: mode, AllowPrivateCA: c.AllowPrivateCA}, Report: report, Source: certcapture.Source{OSVersion: s.OSVersion, CertificateID: s.CertificateID, Name: s.Name, PinnedHostKey: s.PinnedHostKey, Authority: authority, PrivateKey: s.PrivateKey, SmartCardKey: s.SmartCardKey, Trusted: s.Trusted, TrustStore: s.TrustStore}, Requirements: sqlite.CertificateRequirements{ChainKnown: c.Requirements.ChainKnown, ChainSHA256: c.Requirements.ChainSHA256, ServicesKnown: c.Requirements.ServicesKnown, Services: c.Requirements.Services}}
	if a := c.Attempt; a != nil {
		metadata.Attempt = &sqlite.RecoveryCertificateAttempt{ID: a.ID, State: a.State, Position: a.Position, SelectionCount: a.SelectionCount}
	}
	return metadata
}
