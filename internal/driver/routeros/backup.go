package routeros

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/BlackVS/gonetik/deps/gotik-core/rosclient"
	"github.com/BlackVS/gonetik/deps/gotik-core/roscmd"
	"github.com/BlackVS/gonetik/deps/gotik-core/rossftp"

	"github.com/BlackVS/gonetik/internal/driver"
)

var _ driver.BinaryBackuper = (*session)(nil)

// SaveBackup creates an AES-encrypted binary backup on the device. name is
// the bare backup name (no extension); the file lands in /file as name.backup.
func (s *session) SaveBackup(ctx context.Context, name, password string) error {
	if password == "" {
		// An unencrypted system backup leaks secrets to the blob store's
		// plaintext-at-the-router stage; require a password.
		return fmt.Errorf("binary backup requires a non-empty password")
	}
	qName, qPass, err := quote2(name, password)
	if err != nil {
		return err
	}
	cmd := fmt.Sprintf("/system/backup/save name=%s password=%s encryption=aes-sha256", qName, qPass)
	out, err := s.runner.Run(ctx, cmd)
	if err != nil {
		return fmt.Errorf("backup save: %w", err)
	}
	if !strings.Contains(strings.ToLower(out), "backup saved") {
		return fmt.Errorf("backup save: unexpected output: %s", strings.TrimSpace(out))
	}
	return nil
}

// PullFile streams a file from the device's /file store to w.
func (s *session) PullFile(ctx context.Context, remote string, w io.Writer) error {
	sc, err := s.sftp(ctx)
	if err != nil {
		return err
	}
	defer sc.Close()
	if _, _, err := sc.Pull(remote, w); err != nil {
		return err
	}
	return nil
}

// PushFile streams r into a file in the device's /file store.
func (s *session) PushFile(ctx context.Context, r io.Reader, remote string) error {
	sc, err := s.sftp(ctx)
	if err != nil {
		return err
	}
	defer sc.Close()
	if _, _, err := sc.Push(remote, r); err != nil {
		return err
	}
	return nil
}

// RemoveFile deletes a file from the device's /file store.
func (s *session) RemoveFile(ctx context.Context, remote string) error {
	q, err := roscmd.Quote(remote)
	if err != nil {
		return err
	}
	if _, err := s.runner.Run(ctx, "/file/remove "+q); err != nil {
		return fmt.Errorf("file remove: %w", err)
	}
	return nil
}

// quote2 quotes two values for use in a command, failing on either error.
func quote2(a, b string) (string, string, error) {
	qa, err := roscmd.Quote(a)
	if err != nil {
		return "", "", err
	}
	qb, err := roscmd.Quote(b)
	if err != nil {
		return "", "", err
	}
	return qa, qb, nil
}

// LoadBackup restores a binary backup and triggers an immediate reboot. Over
// a non-interactive exec channel RouterOS does NOT prompt "Restore and
// reboot?" — it restores and reboots straight away, printing "System
// configuration restored, rebooting now" (verified live on 7.20.1). The
// reboot may drop the connection as or just after the command completes;
// that transport drop is the expected success signal. A RouterOS CLI error
// (bad password, missing file) is returned as a failure without waiting.
// Callers confirm the true outcome by waiting for the device to return.
func (s *session) LoadBackup(ctx context.Context, name, password string) error {
	qName, qPass, err := quote2(name, password)
	if err != nil {
		return err
	}
	cmd := fmt.Sprintf("/system/backup/load name=%s password=%s", qName, qPass)
	out, err := s.runner.Run(ctx, cmd)
	if strings.Contains(strings.ToLower(out), "restored") {
		return nil // restore accepted; device is rebooting
	}
	var rerr *rosclient.RouterError
	if errors.As(err, &rerr) {
		return fmt.Errorf("restore rejected by device: %w", rerr)
	}
	if err != nil {
		// A transport error with no RouterOS diagnostic is the reboot
		// dropping our connection — treat as issued; wait-for-return decides.
		return nil
	}
	return fmt.Errorf("restore not confirmed by device: %q", strings.TrimSpace(out))
}

func (s *session) sftp(ctx context.Context) (*rossftp.Client, error) {
	if s.client == nil {
		return nil, fmt.Errorf("file transfer requires a live connection")
	}
	return rossftp.Dial(ctx, s.client)
}
