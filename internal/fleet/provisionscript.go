package fleet

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
)

// Provisioning a router for gonetik is the one step gonetik cannot do itself:
// it needs SSH access to configure SSH access. That leaves the operator
// hand-typing a user, a key import and a service list onto every new device,
// which is where transcription errors live — a mistyped key is a login that
// fails for no visible reason, and a forgotten `address=` is an account
// reachable from anywhere.
//
// ProvisionScript writes those commands out instead, with the device's own
// public key already embedded, so the operator pastes rather than types.

// ProvisionOptions tunes the generated script.
type ProvisionOptions struct {
	// AllowReboot explicitly enables update activation for backup-binary accounts.
	AllowReboot bool
	// Profile selects management (the legacy default), backup (exports), or backup-binary.
	Profile string
	// Username the router will create; defaults to the credential's.
	Username string
	// FromCIDR restricts the account to the address gonetik dials from.
	// Empty means no restriction, which the script then says out loud.
	FromCIDR string
	// Harden disables the services gonetik does not use and that no router
	// should be offering in clear text.
	Harden bool
	// Comment is written onto the user.
	Comment string
	// Password for the router account. RouterOS REQUIRES one at `/user add`
	// (it prompts interactively, which a pasted script cannot answer), so
	// leaving this empty does not mean "no password" — it means a random one
	// is generated. The account authenticates by key; the password exists
	// only so it is not a passwordless full-access login, and nobody needs to
	// keep it.
	Password string
}

// randomPassword is what fills ProvisionOptions.Password when the caller does
// not care — which is the normal case, since gonetik authenticates by key and
// the password's only job is to not be empty.
func randomPassword() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// ProvisionScript renders the RouterOS commands that let gonetik in.
//
// The key travels inside the script: `/file add ... contents=` writes it on
// the router, `/user ssh-keys import` reads it, and the temporary file is
// removed — so the whole thing is paste-able into a terminal with nothing to
// upload first. That form needs RouterOS 7; the script says so, and says what
// to do instead on v6, rather than failing in a way the operator has to
// diagnose.
func ProvisionScript(pub, defaultUser string, opts ProvisionOptions) (string, error) {
	if opts.Profile == "backup" || opts.Profile == "backup-binary" {
		return backupProvisionScript(pub, defaultUser, opts)
	}
	if opts.Profile != "" && opts.Profile != "management" {
		return "", fmt.Errorf("unknown provisioning profile %q", opts.Profile)
	}
	user := opts.Username
	if user == "" {
		user = defaultUser
	}
	if user == "" {
		return "", fmt.Errorf("no username: the credential does not name one and none was given")
	}
	pub = strings.TrimSpace(pub)
	if pub == "" {
		return "", fmt.Errorf("no public key to install")
	}
	// The key is written into a RouterOS string literal; a quote or backslash
	// in it would end the literal early. Base64 and the "ssh-rsa" prefix
	// contain neither, so anything that does is not a key we recognise.
	if strings.ContainsAny(pub, "\"\\\n\r") {
		return "", fmt.Errorf("public key contains a character that cannot be embedded in a RouterOS command")
	}
	const keyFile = "gonetik-provision.pub"

	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }

	w("# gonetik provisioning script")
	w("#")
	w("# Paste this into the router's terminal (RouterOS 7), or upload it and run")
	w("#   /import file=<name>.rsc")
	w("#")
	w("# It creates the %q user, installs gonetik's public key, and removes the", user)
	w("# temporary key file.")
	w("#")
	w("# The password below is random and deliberately unrecorded. RouterOS")
	w("# requires one at /user add (it prompts, which a pasted script cannot")
	w("# answer), so the choice is a random password or a passwordless")
	w("# full-access account. gonetik authenticates by key and never uses it.")
	w("#")
	w("# On RouterOS 6 `/file add ... contents=` does not exist. There, upload the")
	w("# .pub yourself and run just the import line below.")
	w("")

	pw := opts.Password
	if pw == "" {
		var err error
		if pw, err = randomPassword(); err != nil {
			return "", fmt.Errorf("generate the router account password: %w", err)
		}
	}
	if strings.ContainsAny(pw, "\"\\\n\r") {
		return "", fmt.Errorf("password contains a character that cannot be embedded in a RouterOS command")
	}
	w(`/user add name=%s group=full password="%s" comment=%q`, user, pw, provisionComment(opts.Comment))
	if opts.FromCIDR != "" {
		w(`/user set %s address=%s`, user, opts.FromCIDR)
	} else {
		w("# NOTE: no source restriction was requested, so this account may be used")
		w("#       from anywhere the SSH service is reachable. To pin it:")
		w("#   /user set %s address=<gonetik-host>/32", user)
	}
	w("")
	w(`/file add name=%s contents="%s"`, keyFile, pub)
	w(`/user ssh-keys import public-key-file=%s user=%s`, keyFile, user)
	// `import` consumes the key file on RouterOS 7 (verified on 7.24.1), so a
	// bare `/file remove` fails with "no such item" and aborts the whole
	// import. `[find ...]` is a no-op when it matches nothing, which keeps the
	// cleanup correct whether or not a given version deletes the file itself.
	w(`/file remove [find name=%q]`, keyFile)
	w("")
	w("# Verify: this must list one key against %s.", user)
	w("/user ssh-keys print")

	if opts.Harden {
		w("")
		w("# gonetik speaks SSH and SFTP only — never the REST or binary API — so")
		w("# the cleartext services below are not needed by it, and are the ones")
		w("# most often left on by accident. winbox and api-ssl are left alone.")
		w("/ip service disable telnet,ftp,www,api")
		w("/ip service print")
	}
	return b.String(), nil
}

func provisionComment(c string) string {
	if c == "" {
		return "managed by gonetik"
	}
	if strings.ContainsAny(c, "\"\\\n\r") {
		return "managed by gonetik"
	}
	return c
}
