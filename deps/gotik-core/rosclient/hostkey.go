package rosclient

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// hostKeyCallback builds the host-key verification policy. Pinning is
// mandatory (docs/ARCHITECTURE.md, "Design principles"); the insecure escape
// hatch is for labs only and
// callers are expected to validate that choice at their config layer.
func hostKeyCallback(cfg Config, logger *slog.Logger) (ssh.HostKeyCallback, error) {
	switch {
	case cfg.HostKeyCallback != nil:
		return cfg.HostKeyCallback, nil
	case cfg.HostKey != "":
		want, err := parseHostKey(cfg.HostKey)
		if err != nil {
			return nil, fmt.Errorf("pinned host key: %w", err)
		}
		wantBytes := want.Marshal()
		return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			if subtle.ConstantTimeCompare(key.Marshal(), wantBytes) == 1 {
				return nil
			}
			return fmt.Errorf("host key mismatch for %s: got %s %s, pinned %s",
				hostname, key.Type(), ssh.FingerprintSHA256(key), want.Type())
		}, nil
	case cfg.KnownHostsFile != "":
		cb, err := knownhosts.New(cfg.KnownHostsFile)
		if err != nil {
			return nil, fmt.Errorf("known_hosts file: %w", err)
		}
		return cb, nil
	case cfg.HostKeyInsecure:
		logger.Warn("host-key verification DISABLED — vulnerable to MITM, lab use only")
		return ssh.InsecureIgnoreHostKey(), nil
	}
	return nil, errors.New("no host-key verification method configured")
}

// parseHostKey accepts the pinned host key in either authorized_keys format
// ("ssh-ed25519 AAAA...") or the known_hosts / ssh-keyscan format with a
// leading host field ("host.example ssh-ed25519 AAAA..." or
// "10.0.0.1 ssh-ed25519 AAAA..."). Being forgiving here means a line pasted
// straight from `ssh-keyscan` works without hand-editing.
func parseHostKey(s string) (ssh.PublicKey, error) {
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(s))
	if err == nil {
		return key, nil
	}
	// Retry after dropping a leading host field (known_hosts format).
	if fields := strings.Fields(s); len(fields) >= 3 {
		key, _, _, _, err2 := ssh.ParseAuthorizedKey([]byte(strings.Join(fields[1:], " ")))
		if err2 == nil {
			return key, nil
		}
	}
	return nil, err
}
