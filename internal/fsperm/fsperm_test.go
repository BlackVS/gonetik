package fsperm

import (
	"os"
	"path/filepath"
	"testing"
)

// TestRestrictToOwnerIsRepeatable is a regression test: on Windows,
// RestrictToOwner runs on every startup (not just first creation), and an
// earlier implementation that recursed into existing children (icacls /T)
// was found — empirically, against a real Windows filesystem — to strip an
// already-hardened child file down to an empty DACL on a second run, a full
// lockout. RestrictToOwner must be safe to call repeatedly against a
// directory that already has files in it.
func TestRestrictToOwnerIsRepeatable(t *testing.T) {
	dir := t.TempDir()

	if err := RestrictToOwner(dir); err != nil {
		t.Fatalf("first RestrictToOwner: %v", err)
	}

	// A file created after the first hardening pass, like gonetik's own
	// database or master key would be.
	filePath := filepath.Join(dir, "created-after-first-harden.txt")
	if err := os.WriteFile(filePath, []byte("secret"), 0o600); err != nil {
		t.Fatalf("write file after first harden: %v", err)
	}

	// Re-running hardening (as happens on every gonetik startup) must not
	// lock the process out of a file it just created.
	if err := RestrictToOwner(dir); err != nil {
		t.Fatalf("second RestrictToOwner: %v", err)
	}

	got, err := os.ReadFile(filePath)
	if err != nil {
		t.Fatalf("read file after second harden (would fail under the empty-DACL regression): %v", err)
	}
	if string(got) != "secret" {
		t.Fatalf("got %q", got)
	}
	if err := os.WriteFile(filePath, []byte("secret2"), 0o600); err != nil {
		t.Fatalf("write file after second harden: %v", err)
	}

	// A third pass, for good measure: repeatable, not just "twice is fine".
	if err := RestrictToOwner(dir); err != nil {
		t.Fatalf("third RestrictToOwner: %v", err)
	}
	if _, err := os.ReadFile(filePath); err != nil {
		t.Fatalf("read file after third harden: %v", err)
	}
}
