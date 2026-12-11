package fleet

import (
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func backupTestKey(t *testing.T) string {
	t.Helper()
	private, err := GenerateSSHKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.ParsePrivateKey([]byte(private))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
}

func TestBackupProvisionSafety(t *testing.T) {
	pub := backupTestKey(t)
	opts := ProvisionOptions{Profile: "backup", FromCIDR: "192.0.2.10/32"}
	s, err := ProvisionScript(pub, "backup-user", opts)
	if err != nil {
		t.Fatal(err)
	}
	again, err := ProvisionScript(pub, "backup-user", opts)
	if err != nil || again != s {
		t.Fatal("preview and download must match")
	}
	last := -1
	body := s[strings.Index(s, "\n{"):]
	for _, step := range []string{"/user find", "/user group find", "/file find", "/user group add", "/user add", "/file add", "/user ssh-keys import", "Expected one SSH key", "/file remove", "/user enable"} {
		pos := strings.Index(body, step)
		if pos <= last {
			t.Fatalf("unsafe order for %s", step)
		}
		last = pos
	}
	for _, want := range []string{"disabled=yes", "address=192.0.2.10/32", "policy=ssh,read,write,sensitive", pub, ":rndstr length=48"} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %s", want)
		}
	}
	for _, forbidden := range []string{"group=full", "/ip service", "PRIVATE KEY"} {
		if strings.Contains(s, forbidden) {
			t.Fatalf("unexpected %s", forbidden)
		}
	}
}

func TestBackupProvisionRejectsUnsafeInputs(t *testing.T) {
	pub := backupTestKey(t)
	for _, username := range []string{"", "admin\n/user enable admin", "x\"", "$user", "x;evil", "backup-", "backup_", strings.Repeat("x", 49)} {
		if _, err := ProvisionScript(pub, username, ProvisionOptions{Profile: "backup", FromCIDR: "192.0.2.1/32"}); err == nil {
			t.Errorf("accepted username %q", username)
		}
	}
	for _, from := range []string{"", "192.0.2.1", "0.0.0.0/0", "::/0", "192.0.2.1/32\n/user enable admin"} {
		if _, err := ProvisionScript(pub, "backup", ProvisionOptions{Profile: "backup", FromCIDR: from}); err == nil {
			t.Errorf("accepted source %q", from)
		}
	}
	for _, key := range []string{pub + "\n" + pub, "command=\"evil\" " + pub, "not a key"} {
		if _, err := ProvisionScript(key, "backup", ProvisionOptions{Profile: "backup", FromCIDR: "::1/128"}); err == nil {
			t.Error("accepted invalid key")
		}
	}
	for _, opt := range []ProvisionOptions{{Harden: true}, {Password: "secret"}, {Comment: "custom"}} {
		opt.Profile = "backup"
		opt.FromCIDR = "192.0.2.1/32"
		if _, err := ProvisionScript(pub, "backup", opt); err == nil {
			t.Error("accepted incompatible override")
		}
	}
}

func TestBinaryBackupProvisionIsExplicit(t *testing.T) {
	pub := backupTestKey(t)
	for _, profile := range []string{"backup", "backup-binary"} {
		s, err := ProvisionScript(pub, "backup-user", ProvisionOptions{Profile: profile, FromCIDR: "192.0.2.10/32"})
		if err != nil {
			t.Fatal(err)
		}
		policy := "policy=ssh,read,write,sensitive"
		if profile == "backup-binary" {
			policy += ",policy,test,ftp"
		}
		if !strings.Contains(s, policy+"\n") {
			t.Fatalf("wrong policy for %s", profile)
		}
		if pos := strings.Index(s, "password-authentication"); pos < 0 || pos > strings.Index(s, "/user group add") {
			t.Fatal("SSH preflight occurs after writes")
		}
		for _, forbidden := range []string{"/ip ssh set", "/ip service", "group=full"} {
			if strings.Contains(s, forbidden) {
				t.Fatalf("unexpected %s", forbidden)
			}
		}
	}
}

func TestBackupProvisionGroupNames(t *testing.T) {
	pub := backupTestKey(t)
	for _, profile := range []string{"backup", "backup-binary"} {
		for _, user := range []string{"gonetik-backup", "branch-backup", "gonetik-backup-branch"} {
			opts := ProvisionOptions{Profile: profile, FromCIDR: "192.0.2.10/32", Username: user}
			script, err := ProvisionScript(pub, "unused-default", opts)
			if err != nil {
				t.Fatal(err)
			}
			guard := `/user group find where name="` + user + `"`
			create := `/user group add name="` + user + `"`
			member := `/user add name="` + user + `" group="` + user + `"`
			for _, want := range []string{guard, create, member} {
				if !strings.Contains(script, want) {
					t.Fatalf("%s/%s missing %s", profile, user, want)
				}
			}
			if strings.Index(script, guard) > strings.Index(script, create) {
				t.Fatal("group collision guard follows mutation")
			}
			opts.Username = ""
			fallback, err := ProvisionScript(pub, user, opts)
			if err != nil || fallback != script {
				t.Fatal("stored username and explicit override differ")
			}
		}
	}
}
