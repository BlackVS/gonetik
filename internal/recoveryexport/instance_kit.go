package recoveryexport

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/url"
	"slices"

	"filippo.io/age"
	"github.com/BlackVS/gonetik/internal/storageformat"
)

const InstanceKitMaxBytes = 16 << 10
const InstanceObjectPrefix = "gonetik/instances/"

var instanceKitMaterial = []string{
	"matching-private-age-identity",
	"independent-s3-read-credentials",
	"tls-trust-roots-if-required",
	"trusted-compatible-recovery-tool",
}

// InstanceRecoveryKit is public connection and trust metadata. Its independently
// retained copy is trusted input. Parsing it cannot authenticate its own origin.
type InstanceRecoveryKit struct {
	Format           string                        `json:"format"`
	Version          int                           `json:"version"`
	ArchiveFormat    string                        `json:"archive_format"`
	ArchiveVersion   int                           `json:"archive_version"`
	Destination      storageformat.Destination     `json:"destination"`
	Prefix           string                        `json:"prefix"`
	Recipient        string                        `json:"recipient"`
	SigningKey       InstanceSigningPublicDocument `json:"signing_key"`
	RequiredMaterial []string                      `json:"required_material"`
}

func NewInstanceRecoveryKit(destination storageformat.Destination, recipient string, signer ed25519.PublicKey) (InstanceRecoveryKit, error) {
	destination, err := storageformat.ValidateDestination(destination)
	if err != nil {
		return InstanceRecoveryKit{}, err
	}
	document, err := NewInstanceSigningPublicDocument(signer)
	if err != nil {
		return InstanceRecoveryKit{}, err
	}
	k := InstanceRecoveryKit{
		Format: "gonetik-instance-recovery-kit", Version: 1,
		ArchiveFormat: "gonetik-instance", ArchiveVersion: 1,
		Destination: destination, Prefix: InstanceObjectPrefix,
		Recipient: recipient, SigningKey: document,
		RequiredMaterial: slices.Clone(instanceKitMaterial),
	}
	return k, k.validate()
}

func ParseInstanceRecoveryKit(raw []byte) (InstanceRecoveryKit, error) {
	var k InstanceRecoveryKit
	if len(raw) == 0 || len(raw) > InstanceKitMaxBytes || !decodeCertificateJSON(raw, &k) || k.validate() != nil {
		return InstanceRecoveryKit{}, errors.New("invalid or unsupported public instance recovery kit")
	}
	return k, nil
}

func (k InstanceRecoveryKit) validate() error {
	if k.Format != "gonetik-instance-recovery-kit" || k.Version != 1 || k.ArchiveFormat != "gonetik-instance" || k.ArchiveVersion != 1 || k.Prefix != InstanceObjectPrefix || !slices.Equal(k.RequiredMaterial, instanceKitMaterial) {
		return errors.New("invalid instance recovery kit contract")
	}
	if !instanceText(k.Destination.Endpoint, 2048) || !instanceText(k.Destination.Region, 100) {
		return errors.New("invalid public S3 connection metadata")
	}
	if _, err := storageformat.ValidateDestination(k.Destination); err != nil {
		return err
	}
	u, err := url.Parse(k.Destination.Endpoint)
	if err != nil || u.Hostname() == "" {
		return errors.New("invalid public S3 origin")
	}
	if _, err = age.ParseX25519Recipient(k.Recipient); err != nil {
		return errors.New("a valid public X25519 recovery recipient is required")
	}
	_, err = k.PublicSigningKey()
	return err
}

func (k InstanceRecoveryKit) PublicSigningKey() (ed25519.PublicKey, error) {
	raw, err := json.Marshal(k.SigningKey)
	if err != nil {
		return nil, err
	}
	return ParseInstanceSigningPublicKey(raw)
}

func (k InstanceRecoveryKit) CheckIdentity(identity *age.X25519Identity) error {
	if identity == nil || identity.Recipient().String() != k.Recipient {
		return errors.New("private recovery identity does not match the kit recipient")
	}
	return nil
}
