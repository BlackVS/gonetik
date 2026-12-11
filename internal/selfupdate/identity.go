package selfupdate

import (
	"errors"
	"fmt"
)

// Identity is emitted without opening configuration or state. Schema names are
// exact migration identifiers; SourceTree identifies the tree built for release.
type Identity struct {
	Product          string `json:"product"`
	Edition          string `json:"edition"`
	Version          string `json:"version"`
	Commit           string `json:"commit"`
	SourceTree       string `json:"source_tree"`
	CapabilityDigest string `json:"capability_digest"`
	SchemaMin        string `json:"schema_min"`
	SchemaMax        string `json:"schema_max"`
	OS               string `json:"os"`
	Arch             string `json:"arch"`
}

// CheckTransition is independent of subscription rights. A lower product
// version is never accepted, even when the target contains more capabilities.
func CheckTransition(from, to Identity, convertHome bool) error {
	if from.Product != "gonetik" || to.Product != "gonetik" {
		return errors.New("upgrade product identity does not match")
	}
	cmp, err := compareVersion(to.Version, from.Version)
	if err != nil {
		return err
	}
	if cmp < 0 {
		return errors.New("product-version downgrade is not supported")
	}
	if from.Edition == to.Edition {
		if cmp == 0 {
			return errors.New("this version and edition are already installed")
		}
		switch from.Edition {
		case "community", "home", "pro", "full":
			return nil
		}
	}
	switch from.Edition {
	case "community":
		if to.Edition == "home" || to.Edition == "pro" {
			return nil
		}
	case "home":
		if to.Edition == "pro" {
			return nil
		}
	case "full":
		if to.Edition == "pro" {
			return nil
		}
	case "pro":
		if to.Edition == "home" {
			if convertHome {
				return nil
			}
			return errors.New("Pro to Home requires explicit conversion confirmation")
		}
	}
	return fmt.Errorf("unsupported edition transition: %s to %s", from.Edition, to.Edition)
}

func (c Candidate) Identity() Identity {
	m := c.Release
	return Identity{Product: m.Product, Edition: m.Edition, Version: m.Version, Commit: m.Commit,
		SourceTree: m.SourceTree, CapabilityDigest: m.CapabilityDigest, SchemaMin: m.SchemaMin,
		SchemaMax: m.SchemaMax, OS: c.Artifact.OS, Arch: c.Artifact.Arch}
}

// MatchIdentity compares the executed, signed candidate to its envelope. Legacy
// full releases predate this protocol and are handled by the bridge path.
func (c Candidate) MatchIdentity(actual Identity) error {
	if c.Release.Schema != 2 {
		return errors.New("compiled identity requires an edition envelope")
	}
	if c.Identity() != actual {
		return errors.New("compiled binary identity differs from its signed release manifest")
	}
	return nil
}
