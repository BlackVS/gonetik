package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"strings"

	"github.com/BlackVS/gonetik/internal/fsperm"
	"github.com/BlackVS/gonetik/internal/selfupdate"
	"github.com/spf13/cobra"
)

// The release build embeds this public key with -X main.releasePublicKey=... .
// An empty developer build cannot authenticate or install an update.
var releasePublicKey string

type upgradeOptions struct {
	Offline, Repository, Kind, Target, TokenFile, Edition string
	Check, Confirm, ConvertHome                           bool
}

func upgradeCmd() *cobra.Command {
	o := upgradeOptions{}
	c := &cobra.Command{Use: "upgrade", Short: "Verify and upgrade this Gonetik service from signed release files", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if cmd.Flags().Changed("config") {
			return errors.New("upgrade uses the standard installed service configuration")
		}
		return executeUpgrade(cmd, o)
	}}
	f := c.Flags()
	f.StringVar(&o.Offline, "offline", "", "local directory containing the manifest, signature and binary")
	f.StringVar(&o.Repository, "repository", "", "override the saved HTTPS repository URL")
	f.StringVar(&o.Kind, "kind", "gitea", "repository type: gitea, github or directory")
	f.StringVar(&o.Target, "target", "", "target stable version; default is the repository's latest release")
	f.StringVar(&o.TokenFile, "token-file", "", "private file containing a read-only repository token")
	f.StringVar(&o.Edition, "edition", "", "target edition; online defaults to the installed edition")
	f.BoolVar(&o.ConvertHome, "convert-home", false, "explicitly convert Pro to Home, preserving data and suspending Pro-only work")
	f.BoolVar(&o.Check, "check", false, "verify and show the upgrade without stopping the service")
	f.BoolVar(&o.Confirm, "confirm", false, "approve backup, service pause, binary replacement and restart")
	addUpgradePlatformCommands(c)
	return c
}

func embeddedReleaseKey() (ed25519.PublicKey, error) {
	key, err := base64.StdEncoding.Strict().DecodeString(releasePublicKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("this build has no embedded project release key")
	}
	return ed25519.PublicKey(key), nil
}

func releaseManifestCmd() *cobra.Command {
	var dir, release, commitID, notesFile, output string
	var legacyBridge bool
	cmd := &cobra.Command{Use: "release-manifest", Short: "Prepare a manifest from standard release binaries without signing it", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if dir == "" || release == "" || commitID == "" || notesFile == "" || output == "" {
			return errors.New("--directory, --release-version, --source-commit, --notes and --output are required")
		}
		file, err := os.Open(notesFile)
		if err != nil {
			return err
		}
		notes, readErr := io.ReadAll(io.LimitReader(file, 16385))
		if err = errors.Join(readErr, file.Close()); err != nil {
			return err
		}
		identity := compiledUpgradeIdentity()
		if identity.Version != release || identity.Commit != commitID {
			return errors.New("manifest version and source commit must match this qualified release binary")
		}
		var data []byte
		if legacyBridge {
			if identity.Edition != "full" {
				return errors.New("legacy envelopes require the explicit full bridge build")
			}
			data, err = selfupdate.PrepareManifest(dir, release, commitID, string(notes))
		} else {
			data, err = selfupdate.PrepareEditionManifest(dir, string(notes), identity)
		}
		if err != nil {
			return err
		}
		dest, err := os.OpenFile(output, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
		if err != nil {
			return err
		}
		_, writeErr := dest.Write(data)
		if err = errors.Join(writeErr, dest.Sync(), dest.Close()); err != nil {
			return err
		}
		cmd.Println("Manifest prepared. Review its version, commit, notes and hashes before signing.")
		return nil
	}}
	cmd.Flags().BoolVar(&legacyBridge, "legacy-bridge", false, "prepare a schema-1 full envelope from an explicitly compiled full bridge")
	cmd.Flags().StringVar(&dir, "directory", "", "directory containing the Linux and Windows amd64 release assets")
	cmd.Flags().StringVar(&release, "release-version", "", "stable release version")
	cmd.Flags().StringVar(&commitID, "source-commit", "", "full source commit SHA")
	cmd.Flags().StringVar(&notesFile, "notes", "", "UTF-8 release notes file, at most 16 KiB")
	cmd.Flags().StringVar(&output, "output", "", "new manifest file; refuses to overwrite")
	return cmd
}

// releaseSignCmd is operator tooling, not a signing service. It only signs a
// prepared manifest and writes the detached signature to the chosen output.
func releaseSignCmd() *cobra.Command {
	var manifest, keyFile, keyEnv, expectedPublic, output string
	c := &cobra.Command{Use: "release-sign", Short: "Sign a prepared release manifest with an operator-held Ed25519 key", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if manifest == "" || output == "" || (keyFile == "") == (keyEnv == "") {
			return errors.New("--manifest, --output and exactly one of --key or --key-env are required")
		}
		var encoded []byte
		if keyEnv != "" {
			if expectedPublic == "" {
				return errors.New("CI signing requires --expected-public-key")
			}
			encoded = []byte(os.Getenv(keyEnv))
			if err := os.Unsetenv(keyEnv); err != nil {
				return errors.New("could not remove signing key from the process environment")
			}
		} else {
			f, err := os.Open(keyFile)
			if err != nil {
				return err
			}
			if err = fsperm.CheckPrivateFile(f); err != nil {
				f.Close()
				return err
			}
			var readErr error
			encoded, readErr = io.ReadAll(io.LimitReader(f, 16385))
			if err = errors.Join(readErr, f.Close()); err != nil {
				clear(encoded)
				return err
			}
		}
		defer clear(encoded)
		if len(encoded) > 16384 {
			return errors.New("signing key file exceeds size limit")
		}
		block, rest := pem.Decode(encoded)
		if block == nil || block.Type != "PRIVATE KEY" || len(rest) != 0 {
			return errors.New("expected one unencrypted PKCS#8 PEM private key")
		}
		defer clear(block.Bytes)
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return errors.New("invalid PKCS#8 signing key")
		}
		key, ok := parsed.(ed25519.PrivateKey)
		if !ok {
			return errors.New("release signing requires an Ed25519 key")
		}
		defer clear(key)
		if expectedPublic != "" {
			f, err := os.Open(expectedPublic)
			if err != nil {
				return err
			}
			data, readErr := io.ReadAll(io.LimitReader(f, 256))
			if err = errors.Join(readErr, f.Close()); err != nil {
				return err
			}
			public, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(string(data)))
			if err != nil || len(public) != ed25519.PublicKeySize || !bytes.Equal(public, key.Public().(ed25519.PublicKey)) {
				return errors.New("signing secret does not match the reviewed public key")
			}
		}
		input, err := os.Open(manifest)
		if err != nil {
			return err
		}
		data, readErr := io.ReadAll(io.LimitReader(input, (64<<10)+1))
		closeErr := input.Close()
		if err = errors.Join(readErr, closeErr); err != nil {
			return err
		}
		sig, err := selfupdate.SignManifest(data, key)
		if err != nil {
			return err
		}
		dest, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		_, writeErr := dest.Write(sig)
		if err = errors.Join(writeErr, dest.Sync(), dest.Close()); err != nil {
			return err
		}
		cmd.Println("Release manifest signed. Publish the unchanged manifest, signature and matching binaries together.")
		return nil
	}}
	c.Flags().StringVar(&manifest, "manifest", "", "prepared gonetik-release.json file")
	c.Flags().StringVar(&keyFile, "key", "", "private PKCS#8 Ed25519 PEM file (never published)")
	c.Flags().StringVar(&keyEnv, "key-env", "", "environment variable containing a CI secret in PKCS#8 PEM format; never pass the secret itself")
	c.Flags().StringVar(&expectedPublic, "expected-public-key", "", "reviewed base64 Ed25519 public-key file; required with --key-env")
	c.Flags().StringVar(&output, "output", "", "new detached signature file; refuses to overwrite")
	return c
}
