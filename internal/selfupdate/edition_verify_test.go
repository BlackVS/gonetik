package selfupdate

import (
	"context"
	"os"
	"strings"
	"testing"
)

func TestSignedEditionEnvelope(t *testing.T) {
	r := fixture(t)
	r.manifest.Schema = 2
	r.manifest.Edition = "home"
	r.manifest.CapabilityDigest = strings.Repeat("b", 64)
	r.manifest.SourceTree = strings.Repeat("c", 40)
	r.manifest.SchemaMin = "0001_init"
	r.manifest.SchemaMax = "0057_notification_suspension"
	r.publish(t)
	if _, err := Verify(context.Background(), r.state, Source{}, r.dir, "", "v0.8.0", r.public); err == nil {
		t.Fatal("legacy verifier accepted edition manifest")
	}
	installed := Identity{Product: "gonetik", Edition: "pro", Version: r.manifest.Version}
	if _, err := VerifyEdition(context.Background(), r.state, Source{}, r.dir, "", installed, false, r.public); err == nil {
		t.Fatal("conversion did not require confirmation")
	}
	c, err := VerifyEdition(context.Background(), r.state, Source{}, r.dir, "", installed, true, r.public)
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(c.File)
	actual := c.Identity()
	if err := c.MatchIdentity(actual); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"edition", "capabilities", "tree", "schema", "platform", "version", "commit"} {
		altered := actual
		switch field {
		case "edition":
			altered.Edition = "pro"
		case "capabilities":
			altered.CapabilityDigest = strings.Repeat("d", 64)
		case "tree":
			altered.SourceTree = strings.Repeat("d", 40)
		case "schema":
			altered.SchemaMax = "0058_unknown"
		case "platform":
			altered.Arch = "arm64"
		case "version":
			altered.Version = "v0.9.1"
		case "commit":
			altered.Commit = strings.Repeat("d", 40)
		}
		if c.MatchIdentity(altered) == nil {
			t.Fatalf("accepted changed %s", field)
		}
	}
}
