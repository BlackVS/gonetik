package edition

import "github.com/BlackVS/gonetik/internal/capability"

// Metadata describes compiled local features, not remote subscription rights.
type Metadata struct {
	Edition          string          `json:"edition"`
	Capabilities     []capability.ID `json:"capabilities"`
	CapabilityDigest string          `json:"capability_digest"`
}

func Info() Metadata {
	root := Current()
	return Metadata{root.Name, root.Capabilities.IDs(), root.Capabilities.Digest()}
}
