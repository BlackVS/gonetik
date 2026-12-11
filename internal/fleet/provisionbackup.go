package fleet

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"

	"golang.org/x/crypto/ssh"
)

var provisionUsername = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9_-]{0,46}[A-Za-z0-9])?$`)

// backupProvisionScript is deterministic: the password is generated when the
// operator runs the script, so previews and downloads contain no password.
func backupProvisionScript(pub, defaultUser string, opts ProvisionOptions) (string, error) {
	user := opts.Username
	if user == "" {
		user = defaultUser
	}
	if !provisionUsername.MatchString(user) {
		return "", fmt.Errorf("backup username must be 1-48 letters, digits, underscores or hyphens, starting and ending with a letter or digit")
	}
	prefix, err := netip.ParsePrefix(opts.FromCIDR)
	if err != nil || prefix.Bits() == 0 {
		return "", fmt.Errorf("backup setup requires a source CIDR narrower than /0")
	}
	if opts.Harden || opts.Password != "" || opts.Comment != "" {
		return "", fmt.Errorf("backup setup does not accept hardening, password or comment overrides")
	}
	key, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(pub))
	if err != nil || len(options) != 0 || len(strings.TrimSpace(string(rest))) != 0 {
		return "", fmt.Errorf("backup setup requires one SSH public key without options")
	}
	if key.Type() != ssh.KeyAlgoRSA && key.Type() != ssh.KeyAlgoED25519 {
		return "", fmt.Errorf("backup setup supports RSA or Ed25519 SSH keys")
	}
	pub = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	policy := "ssh,read,write,sensitive"
	warning := "Configuration exports only; binary backups require the backup-binary profile."
	if opts.Profile == "backup-binary" {
		policy += ",policy,test,ftp"
		warning = "Binary backups: policy grants user management, test grants diagnostic tools, ftp grants file transfer (including FTP if enabled)."
	}
	if opts.AllowReboot {
		if opts.Profile != "backup-binary" {
			return "", fmt.Errorf("update access requires the backup-binary profile")
		}
		policy += ",reboot"
		warning += " Reboot permission enables RouterOS and RouterBOARD update activation."
	}
	group, file := user, "gonetik-"+user+".pub"
	return fmt.Sprintf(`# Gonetik backup setup for RouterOS 7 with /file add and :rndstr support.
# Run through a trusted router terminal. Generation does not contact the router.
# %[7]s
# Permissions: %[6]s. These grant access beyond backups.
# SSH must already reject passwords for accounts with keys. Global settings are not changed.
# Existing objects cause an error. If interrupted, inspect the disabled account before retrying.
{
:local authMode [/ip ssh get password-authentication]
:if (($authMode != "yes-if-no-key") && ($authMode != "no")) do={ :error "Set SSH password-authentication to yes-if-no-key or no before setup; review its effect on administrators first" }
:if ([:len [/user find where name="%[1]s"]] > 0) do={ :error "Setup user already exists" }
:if ([:len [/user group find where name="%[2]s"]] > 0) do={ :error "Setup group already exists" }
:if ([:len [/file find where name="%[3]s"]] > 0) do={ :error "Setup key file already exists" }
/user group add name="%[2]s" policy=%[6]s
/user add name="%[1]s" group="%[2]s" address=%[4]s disabled=yes password=([:rndstr length=48] . "aA7!") comment="Gonetik backup access"
/file add name="%[3]s" contents="%[5]s"
/user ssh-keys import public-key-file="%[3]s" user="%[1]s"
:if ([:len [/user ssh-keys find where user="%[1]s"]] != 1) do={ :error "Expected one SSH key; account remains disabled" }
/file remove [find where name="%[3]s"]
/user enable [find where name="%[1]s"]
:put "Gonetik backup access enabled."
/user print where name="%[1]s"
/user ssh-keys print where user="%[1]s"
}
`, user, group, file, prefix.Masked(), pub, policy, warning), nil
}
