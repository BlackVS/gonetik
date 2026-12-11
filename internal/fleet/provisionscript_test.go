package fleet

import (
	"strings"
	"testing"
)

const testPub = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC8nQsA24 gonetik@r1"

// The shapes below were all learned from a real RouterOS 7.24.1 device, not
// from the manual: each one is a way the generated script failed on the wire.
func TestProvisionScriptRunsOnRouterOS(t *testing.T) {
	s, err := ProvisionScript(testPub, "gonetik", ProvisionOptions{FromCIDR: "10.0.0.9/32"})
	if err != nil {
		t.Fatal(err)
	}

	// `/user add` without password= aborts a pasted script: RouterOS prompts
	// for it interactively, and a script cannot answer.
	if !strings.Contains(s, "/user add") || !strings.Contains(s, "password=") {
		t.Errorf("/user add must carry a password or the import aborts:\n%s", s)
	}
	// `import` consumes the key file, so a bare remove fails "no such item"
	// and aborts everything after it.
	if strings.Contains(s, "/file remove gonetik") {
		t.Errorf("the cleanup must be [find ...], which tolerates an already-consumed file:\n%s", s)
	}
	if !strings.Contains(s, "/file remove [find name=") {
		t.Errorf("missing the idempotent cleanup:\n%s", s)
	}
	if !strings.Contains(s, testPub) {
		t.Error("the public key must be embedded; the point is that nothing is uploaded first")
	}
	if !strings.Contains(s, "address=10.0.0.9/32") {
		t.Error("the source restriction was requested and must appear")
	}
}

// Without a password the account would be a passwordless full-access login —
// worse than what provisioning replaces. A random one is generated instead,
// and two runs must not produce the same one.
func TestProvisionScriptGeneratesADistinctPassword(t *testing.T) {
	a, err := ProvisionScript(testPub, "gonetik", ProvisionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	b, err := ProvisionScript(testPub, "gonetik", ProvisionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pwA, pwB := passwordFrom(t, a), passwordFrom(t, b)
	if pwA == "" || pwA == pwB {
		t.Fatalf("expected a distinct random password per run, got %q and %q", pwA, pwB)
	}
	if len(pwA) < 20 {
		t.Errorf("generated password is too short to be worth having: %q", pwA)
	}
}

// No source restriction is legal but must be said out loud, not silently
// produce an account reachable from anywhere.
func TestProvisionScriptSaysWhenTheAccountIsUnrestricted(t *testing.T) {
	s, err := ProvisionScript(testPub, "gonetik", ProvisionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(s, "no source restriction") {
		t.Errorf("an unrestricted account must be called out:\n%s", s)
	}
}

// A key or password carrying a quote would end the RouterOS string literal
// early and turn the rest into commands.
func TestProvisionScriptRefusesUnembeddableValues(t *testing.T) {
	if _, err := ProvisionScript(`ssh-rsa AAA" /user add name=evil`, "gonetik", ProvisionOptions{}); err == nil {
		t.Error("a key containing a quote must be refused")
	}
	if _, err := ProvisionScript(testPub, "gonetik", ProvisionOptions{Password: `a"b`}); err == nil {
		t.Error("a password containing a quote must be refused")
	}
	if _, err := ProvisionScript(testPub, "", ProvisionOptions{}); err == nil {
		t.Error("no username anywhere must be refused")
	}
}

func passwordFrom(t *testing.T, script string) string {
	t.Helper()
	for line := range strings.SplitSeq(script, "\n") {
		if !strings.HasPrefix(line, "/user add ") {
			continue
		}
		_, rest, ok := strings.Cut(line, `password="`)
		if !ok {
			t.Fatalf("no password in: %s", line)
		}
		pw, _, _ := strings.Cut(rest, `"`)
		return pw
	}
	return ""
}
