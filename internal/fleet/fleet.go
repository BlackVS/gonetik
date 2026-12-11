// Package fleet is the connective tissue between the inventory and the
// drivers: it resolves a device's credential, enforces the per-device
// host-key pinning policy (TOFU), and opens driver sessions. Jobs, the API,
// and the CLI all dial through here.
package fleet

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/driver"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

// Manager dials devices.
type Manager struct {
	Store  *sqlite.Store
	Box    *secret.Box
	Logger *slog.Logger
}

// credentialSecret is the JSON stored encrypted per credential.
type credentialSecret struct {
	Password string `json:"password,omitempty"`
	KeyPEM   string `json:"key_pem,omitempty"`
	KeyPass  string `json:"key_pass,omitempty"`
}

// Dial opens an authenticated session to the device using its stored
// credential and pinned host key.
func (m *Manager) Dial(ctx context.Context, dev domain.Device) (driver.Session, error) {
	drv, err := driver.Get(dev.Driver)
	if err != nil {
		return nil, err
	}
	if dev.CredentialID == 0 {
		return nil, fmt.Errorf("device %s has no credential assigned", dev.Name)
	}
	credName, username, sealed, err := m.Store.CredentialCipher(ctx, dev.CredentialID)
	if err != nil {
		return nil, fmt.Errorf("load credential: %w", err)
	}
	plain, err := m.Box.Open(sealed, secret.CredentialAAD(dev.CredentialID))
	if err != nil {
		// Rows sealed before the AAD moved from name to row id still open
		// under the legacy binding; migrate them to the current AAD on first
		// use so an existing install keeps dialing across the change.
		legacy, lerr := m.Box.Open(sealed, secret.LegacyCredentialAAD(credName))
		if lerr != nil {
			return nil, fmt.Errorf("decrypt credential %s: %w", credName, err)
		}
		plain = legacy
		if resealed, serr := m.Box.Seal(plain, secret.CredentialAAD(dev.CredentialID)); serr == nil {
			if uerr := m.Store.SetCredentialCipher(ctx, dev.CredentialID, resealed); uerr == nil {
				m.logger().Info("credential migrated to id-bound sealing", "credential", credName)
			}
		}
	}
	var cs credentialSecret
	if err := json.Unmarshal(plain, &cs); err != nil {
		return nil, fmt.Errorf("credential %s payload: %w", credName, err)
	}

	return drv.Dial(ctx, driver.Target{
		Address:         dev.Address,
		Port:            dev.Port,
		Username:        username,
		Password:        cs.Password,
		KeyPEM:          []byte(cs.KeyPEM),
		KeyPass:         cs.KeyPass,
		HostKeyCallback: m.hostKeyCallback(ctx, dev),
	})
}

// hostKeyCallback implements trust-on-first-use against the known_hosts
// table: the first contact pins the key; any later mismatch hard-fails and
// names the explicit re-trust escape hatch.
func (m *Manager) hostKeyCallback(ctx context.Context, dev domain.Device) ssh.HostKeyCallback {
	return func(hostname string, _ net.Addr, key ssh.PublicKey) error {
		presented := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
		observation, err := m.Store.ObserveHostKey(ctx, dev, key)
		if err != nil {
			return fmt.Errorf("host-key verification: %w", err)
		}
		if observation.FirstContact {
			m.logger().Info("host key pinned (TOFU)", "device", dev.Name, "fingerprint", ssh.FingerprintSHA256(key))
		}
		if subtle.ConstantTimeCompare([]byte(observation.PinnedKey), []byte(presented)) == 1 {
			return nil
		}
		return fmt.Errorf("host key mismatch for %s (%s): presented %s %s, pinned differs — "+
			"if the device was legitimately reinstalled, re-trust with: gonetik device trust-hostkey %s",
			dev.Name, hostname, key.Type(), ssh.FingerprintSHA256(key), dev.Name)
	}
}

func (m *Manager) logger() *slog.Logger {
	if m.Logger != nil {
		return m.Logger
	}
	return slog.Default()
}

// PublicKey returns the OpenSSH public key for a device's stored credential,
// with the username it authenticates as. It is what a router needs to let
// gonetik in, and it is derived from the private key gonetik already holds —
// so provisioning never asks the operator to keep a matching .pub around, or
// to work out which of several keys a device was registered with.
//
// It never dials: this is the step that happens BEFORE the device will talk
// to us.
func (m *Manager) PublicKey(ctx context.Context, dev domain.Device) (pub, username string, err error) {
	if dev.CredentialID == 0 {
		return "", "", fmt.Errorf("device %s has no credential assigned", dev.Name)
	}
	cs, username, err := m.credential(ctx, dev)
	if err != nil {
		return "", "", err
	}
	if cs.KeyPEM == "" {
		return "", username, fmt.Errorf("device %s authenticates by password, not a key; there is no public key to install", dev.Name)
	}
	var signer ssh.Signer
	if cs.KeyPass != "" {
		signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(cs.KeyPEM), []byte(cs.KeyPass))
	} else {
		signer, err = ssh.ParsePrivateKey([]byte(cs.KeyPEM))
	}
	if err != nil {
		return "", username, fmt.Errorf("parse the stored private key: %w", err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))), username, nil
}

// credential decrypts a device's credential, migrating a legacy sealing the
// same way Dial does.
func (m *Manager) credential(ctx context.Context, dev domain.Device) (credentialSecret, string, error) {
	credName, username, sealed, err := m.Store.CredentialCipher(ctx, dev.CredentialID)
	if err != nil {
		return credentialSecret{}, "", fmt.Errorf("load credential: %w", err)
	}
	plain, err := m.Box.Open(sealed, secret.CredentialAAD(dev.CredentialID))
	if err != nil {
		legacy, lerr := m.Box.Open(sealed, secret.LegacyCredentialAAD(credName))
		if lerr != nil {
			return credentialSecret{}, username, fmt.Errorf("decrypt credential %s: %w", credName, err)
		}
		plain = legacy
	}
	var cs credentialSecret
	if err := json.Unmarshal(plain, &cs); err != nil {
		return credentialSecret{}, username, fmt.Errorf("credential %s payload: %w", credName, err)
	}
	return cs, username, nil
}
