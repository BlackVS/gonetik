package selfupdate

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPrepareManifest(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"gonetik-linux-amd64", "gonetik-windows-amd64.exe"} {
		writeFixture(t, filepath.Join(dir, name), []byte(name))
	}
	data, err := PrepareManifest(dir, "v0.9.0", strings.Repeat("a", 40), "Reviewed notes.")
	if err != nil {
		t.Fatal(err)
	}
	var manifest Manifest
	if err = json.Unmarshal(data, &manifest); err != nil {
		t.Fatal(err)
	}
	if len(manifest.Artifacts) != 2 {
		t.Fatal("missing release platform")
	}
	for _, asset := range manifest.Artifacts {
		digest := sha256.Sum256([]byte(asset.Name))
		if asset.Bytes != int64(len(asset.Name)) || asset.SHA256 != hex.EncodeToString(digest[:]) {
			t.Fatal("incorrect artifact identity")
		}
	}
	_, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = SignManifest(data, private); err != nil {
		t.Fatal(err)
	}
	if _, err = PrepareManifest(dir, "dev", strings.Repeat("a", 40), ""); err == nil {
		t.Fatal("accepted development version")
	}
	if _, err = PrepareManifest(dir, "v0.9.0", strings.Repeat("a", 40), strings.Repeat("x", 16385)); err == nil {
		t.Fatal("accepted oversized notes")
	}
	if err = os.Remove(filepath.Join(dir, "gonetik-windows-amd64.exe")); err != nil {
		t.Fatal(err)
	}
	if _, err = PrepareManifest(dir, "v0.9.0", strings.Repeat("a", 40), ""); err == nil {
		t.Fatal("accepted missing release asset")
	}
}
