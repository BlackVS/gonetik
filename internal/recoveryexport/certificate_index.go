package recoveryexport

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/BlackVS/gonetik/internal/certcontainer"
)

type manifestIdentity struct {
	SHA256                string `json:"sha256"`
	SPKISHA256            string `json:"spki_sha256"`
	BasicConstraintsKnown bool   `json:"basic_constraints_known"`
	IsCA                  bool   `json:"is_ca"`
	KeyCertSign           bool   `json:"key_cert_sign"`
}
type manifestCertificateSource struct {
	OSVersion     string   `json:"os_version"`
	CertificateID string   `json:"certificate_id"`
	Name          string   `json:"name"`
	PinnedHostKey string   `json:"pinned_host_key"`
	Authority     string   `json:"authority"`
	PrivateKey    *bool    `json:"private_key"`
	SmartCardKey  *bool    `json:"smart_card_key"`
	Trusted       *bool    `json:"trusted"`
	TrustStore    []string `json:"trust_store"`
}
type manifestRequirements struct {
	ChainKnown    bool     `json:"chain_known"`
	ChainSHA256   []string `json:"chain_sha256"`
	ServicesKnown bool     `json:"services_known"`
	Services      []string `json:"services"`
}
type manifestAttempt struct {
	ID             string `json:"id"`
	State          string `json:"state"`
	Position       int    `json:"position"`
	SelectionCount int    `json:"selection_count"`
}
type manifestCertificate struct {
	OperationID      string                    `json:"operation_id"`
	DeviceID         int64                     `json:"device_id"`
	DeviceInstanceID string                    `json:"device_instance_id"`
	Detached         bool                      `json:"detached"`
	Path             string                    `json:"path"`
	Mode             string                    `json:"mode"`
	AllowPrivateCA   bool                      `json:"allow_private_ca"`
	CreatedAt        time.Time                 `json:"created_at"`
	VerifiedAt       time.Time                 `json:"verified_at"`
	PublishedAt      time.Time                 `json:"published_at"`
	SizeBytes        int                       `json:"size_bytes"`
	SHA256           string                    `json:"sha256"`
	Selected         manifestIdentity          `json:"selected"`
	Others           []manifestIdentity        `json:"others"`
	HasPrivateKey    bool                      `json:"has_private_key"`
	HasMAC           bool                      `json:"has_mac"`
	Source           manifestCertificateSource `json:"source"`
	Requirements     manifestRequirements      `json:"requirements"`
	Attempt          *manifestAttempt          `json:"attempt"`
}

func identityForManifest(i certcontainer.Identity) manifestIdentity {
	return manifestIdentity{hex.EncodeToString(i.SHA256[:]), hex.EncodeToString(i.SPKISHA256[:]), i.BasicConstraintsKnown, i.IsCA, i.KeyCertSign}
}

// The reader has already validated these fields. Map them explicitly rather
// than serializing storage structs or their numeric enums into a public format.
func certificateForManifest(a CertificateArtifact) manifestCertificate {
	mode := "public_only"
	if a.Selection.Mode == certcontainer.PrivateKeyRequired {
		mode = "private_key_required"
	}
	s := a.Source
	q := a.Requirements
	m := manifestCertificate{
		OperationID: a.OperationID, DeviceID: a.Binding.DeviceID, DeviceInstanceID: a.Binding.InstanceID, Detached: a.Detached, Path: a.Path, Mode: mode, AllowPrivateCA: a.Selection.AllowPrivateCA,
		CreatedAt: a.CreatedAt, VerifiedAt: a.VerifiedAt, PublishedAt: a.PublishedAt, SizeBytes: a.Report.SizeBytes, SHA256: hex.EncodeToString(a.Report.SHA256[:]), Selected: identityForManifest(a.Report.Selected), Others: []manifestIdentity{}, HasPrivateKey: a.Report.HasPrivateKey, HasMAC: a.Report.HasMAC,
		Source:       manifestCertificateSource{s.OSVersion, s.CertificateID, s.Name, s.PinnedHostKey, []string{"unknown", "no", "yes"}[s.Authority], s.PrivateKey, s.SmartCardKey, s.Trusted, append([]string{}, s.TrustStore...)},
		Requirements: manifestRequirements{q.ChainKnown, append([]string{}, q.ChainSHA256...), q.ServicesKnown, append([]string{}, q.Services...)},
	}
	for _, i := range a.Report.Others {
		m.Others = append(m.Others, identityForManifest(i))
	}
	if a.Attempt != nil {
		p := a.Attempt
		m.Attempt = &manifestAttempt{p.ID, p.State, p.Position, p.SelectionCount}
	}
	return m
}

type manifestOrdinarySelection struct {
	AllDevices bool    `json:"all_devices"`
	DeviceIDs  []int64 `json:"device_ids,omitempty"`
	Kinds      []Kind  `json:"kinds"`
}

func encodeCertificateManifest(ctx context.Context, limit int64, created time.Time, producer string, s CertificateSelection, devices []Device, artifacts []manifestArtifact, certs []manifestCertificate) ([]byte, error) {
	header := struct {
		Version         int       `json:"version"`
		CreatedAt       time.Time `json:"created_at"`
		ProducerVersion string    `json:"producer_version"`
		Selection       struct {
			Ordinary       *manifestOrdinarySelection `json:"ordinary"`
			CertificateIDs []string                   `json:"certificate_ids"`
		} `json:"selection"`
	}{Version: 2, CreatedAt: created, ProducerVersion: producer}
	header.Selection.CertificateIDs = s.OperationIDs
	if s.Ordinary != nil {
		o := s.Ordinary
		header.Selection.Ordinary = &manifestOrdinarySelection{o.AllDevices, o.DeviceIDs, o.Kinds}
	}
	b, err := json.Marshal(header)
	if err != nil {
		return nil, errors.New("cannot encode certificate manifest header")
	}
	buf := &boundedBuffer{ctx: ctx, limit: limit}
	if _, err = buf.Write(b[:len(b)-1]); err != nil {
		return nil, errors.New("archive manifest byte limit exceeded")
	}
	if err = encodeInventory(buf, limit, devices, artifacts); err != nil {
		return nil, err
	}
	if _, err = buf.Write([]byte(",\"certificates\":[")); err != nil {
		return nil, errors.New("archive manifest byte limit exceeded")
	}
	for i, c := range certs {
		// Certificate metadata has already passed fixed 1 MiB and field bounds.
		if err = encodeIndexItem(buf, i, c); err != nil {
			return nil, errors.New("archive manifest byte limit exceeded")
		}
	}
	if _, err = buf.Write([]byte("]}\n")); err != nil {
		return nil, errors.New("archive manifest byte limit exceeded")
	}
	return buf.Bytes(), nil
}

const binarySecretKind = "routeros_binary_password"
const certificateSecretKind = "certificate_pkcs12_password"

type recoverySecret interface{ recoverySecret() }
type binaryRecoverySecret struct {
	Kind     string `json:"kind"`
	DeviceID int64  `json:"device_id"`
	BackupID int64  `json:"backup_id"`
	Path     string `json:"path"`
	Value    string `json:"value"`
}

func (binaryRecoverySecret) recoverySecret() {}

type certificateRecoverySecret struct {
	Kind             string `json:"kind"`
	DeviceID         int64  `json:"device_id"`
	DeviceInstanceID string `json:"device_instance_id"`
	OperationID      string `json:"operation_id"`
	Path             string `json:"path"`
	Value            string `json:"value"`
}

func (certificateRecoverySecret) recoverySecret() {}

// Require a bijection in payload order, matching full bindings and typed IDs.
func validSecretMappings(artifacts []manifestArtifact, certs []manifestCertificate, entries []recoverySecret) bool {
	i := 0
	for _, a := range artifacts {
		if a.Kind == Binary {
			if i >= len(entries) {
				return false
			}
			p, ok := entries[i].(binaryRecoverySecret)
			if !ok || p.Kind != binarySecretKind || p.DeviceID != a.DeviceID || p.BackupID != a.ArtifactID || p.Path != a.Path || p.Value == "" {
				return false
			}
			i++
		}
	}
	for _, c := range certs {
		if c.Mode == "private_key_required" {
			if i >= len(entries) {
				return false
			}
			p, ok := entries[i].(certificateRecoverySecret)
			if !ok || p.Kind != certificateSecretKind || p.DeviceID != c.DeviceID || p.DeviceInstanceID != c.DeviceInstanceID || p.OperationID != c.OperationID || p.Path != c.Path || len(p.Value) != 64 || !hexSize(p.Value, 32) {
				return false
			}
			i++
		}
	}
	return i == len(entries)
}

func encodeRecoverySecrets(ctx context.Context, limit int64, entries []recoverySecret) ([]byte, error) {
	buf := &boundedBuffer{ctx: ctx, limit: limit}
	if _, err := buf.Write([]byte("{\"version\":2,\"entries\":[")); err != nil {
		return nil, errors.New("archive recovery-secret index byte limit exceeded")
	}
	for i, p := range entries {
		var path, value string
		switch v := p.(type) {
		case binaryRecoverySecret:
			path, value = v.Path, v.Value
		case certificateRecoverySecret:
			path, value = v.Path, v.Value
		default:
			return nil, errors.New("invalid recovery-secret kind")
		}
		if err := checkIndexStrings(limit, path, value); err != nil {
			return nil, err
		}
		if err := encodeIndexItem(buf, i, p); err != nil {
			return nil, errors.New("archive recovery-secret index byte limit exceeded")
		}
	}
	if _, err := buf.Write([]byte("]}\n")); err != nil {
		return nil, errors.New("archive recovery-secret index byte limit exceeded")
	}
	return buf.Bytes(), nil
}
