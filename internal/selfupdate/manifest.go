package selfupdate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
)

// PrepareManifest hashes the two standard release assets without executing
// either. Signing remains a separate operator action with a private key.
func PrepareManifest(dir, version, commit, notes string) ([]byte, error) {
	return prepareManifest(dir, Manifest{Schema: 1, Product: "gonetik", Edition: "full", Version: version, Commit: commit, Notes: notes})
}

// PrepareEditionManifest uses identity captured from the qualified build. The
// consumer still checks the executable against the signed envelope itself.
func PrepareEditionManifest(dir, notes string, identity Identity) ([]byte, error) {
	return prepareManifest(dir, Manifest{Schema: 2, Product: identity.Product, Edition: identity.Edition,
		Version: identity.Version, Commit: identity.Commit, Notes: notes, SourceTree: identity.SourceTree,
		CapabilityDigest: identity.CapabilityDigest, SchemaMin: identity.SchemaMin, SchemaMax: identity.SchemaMax})
}

func prepareManifest(dir string, m Manifest) ([]byte, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	for _, platform := range []struct{ name, os string }{{"gonetik-linux-amd64", "linux"}, {"gonetik-windows-amd64.exe", "windows"}} {
		file, err := root.Open(platform.name)
		if err != nil {
			return nil, err
		}
		info, err := file.Stat()
		if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxArtifactBytes {
			file.Close()
			return nil, errors.New("release assets must be nonempty regular files within the size limit")
		}
		hash := sha256.New()
		n, copyErr := io.Copy(hash, io.LimitReader(file, maxArtifactBytes+1))
		if err = errors.Join(copyErr, file.Close()); err != nil {
			return nil, err
		}
		if n != info.Size() {
			return nil, errors.New("release asset changed while preparing its manifest")
		}
		m.Artifacts = append(m.Artifacts, Artifact{Name: platform.name, OS: platform.os, Arch: "amd64", Bytes: n, SHA256: hex.EncodeToString(hash.Sum(nil))})
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	data = append(data, '\n')
	if _, err = decodeManifest(data); err != nil {
		return nil, err
	}
	return data, nil
}
