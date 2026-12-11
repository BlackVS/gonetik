package driver

import (
	"context"
	"errors"
)

var (
	ErrCertificateUnsupported  = errors.New("certificate inventory is unsupported")
	ErrCertificateInaccessible = errors.New("certificate inventory is inaccessible")
	ErrCertificateUnknown      = errors.New("certificate inventory could not be established")
)

// Certificate contains reported metadata, never a certificate body or key.
// Nil flags mean unknown; a key-present flag does not prove exportability.
type Certificate struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Fingerprint  string   `json:"reported_fingerprint"`
	PrivateKey   *bool    `json:"private_key"`
	SmartCardKey *bool    `json:"smart_card_key"`
	Authority    *bool    `json:"authority"`
	Trusted      *bool    `json:"trusted"`
	TrustStore   []string `json:"trust_store"`
}

// CertificateInspector is separate from backup/export capabilities.
type CertificateInspector interface {
	Certificates(context.Context) ([]Certificate, error)
}

type CertificateInventory struct {
	State        string        `json:"state"`
	Certificates []Certificate `json:"certificates"`
}
