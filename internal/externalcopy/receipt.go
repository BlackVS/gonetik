package externalcopy

import "github.com/BlackVS/gonetik/internal/recoveryexport"

type CaptureReceipt struct {
	Output          string                           `json:"output"`
	Devices         int                              `json:"devices"`
	Artifacts       int                              `json:"artifacts"`
	CiphertextBytes int64                            `json:"ciphertext_bytes"`
	SHA256          string                           `json:"sha256"`
	Selection       []recoveryexport.ArtifactReceipt `json:"selection"`
	CleanupRequired bool                             `json:"cleanup_required"`
}
