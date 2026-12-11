package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/BlackVS/gonetik/internal/domain"
	"golang.org/x/crypto/ssh"
)

var ErrSSHDeviceChanged = errors.New("device or endpoint changed while connecting; retry using the current device settings")

// Acquire SQLite's write lock without assigning the referenced primary key.
// Assigning id, even to itself, checks child tables and scans growing history.
const observeSSHDeviceLock = `UPDATE devices SET updated_at=updated_at WHERE id=? AND address=? AND port=? AND driver=? AND instance_id=?`
const trustSSHDeviceLock = `UPDATE devices SET updated_at=updated_at WHERE id=?`

// HostKeyObservation reports only committed trust state.
type HostKeyObservation struct {
	PinnedKey    string
	FirstContact bool
}

var ErrSSHIdentityChanged = errors.New("SSH identity evidence changed; refresh the device page and verify the fingerprint again")

// SSHIdentityChange is untrusted evidence, not permission to authenticate.
type SSHIdentityChange struct {
	Address        string
	Port           int
	Token          string
	OldFingerprint string
	NewFingerprint string
	KeyType        string
	ObservedAt     string
}

func hostPublicKey(raw string) (ssh.PublicKey, error) {
	if len(raw) > 16384 {
		return nil, fmt.Errorf("SSH public key is too large")
	}
	k, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(raw))
	if err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("invalid SSH public key")
	}
	return k, nil
}

// ObserveHostKey serializes TOFU, mismatch evidence and explicit replacement.
// A stale dial for a changed endpoint cannot pin a key or supply evidence.
// The returned pin is compared by the caller before authentication proceeds.
func (s *Store) ObserveHostKey(ctx context.Context, dev domain.Device, key ssh.PublicKey) (HostKeyObservation, error) {
	raw := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return HostKeyObservation{}, err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, observeSSHDeviceLock, dev.ID, dev.Address, dev.Port, dev.Driver, dev.InstanceID)
	if err != nil {
		return HostKeyObservation{}, err
	}
	n, _ := result.RowsAffected()
	if n != 1 {
		return HostKeyObservation{}, ErrSSHDeviceChanged
	}
	if _, keyErr := hostPublicKey(raw); keyErr != nil {
		// Refused evidence still supersedes an earlier observed candidate.
		if _, err = tx.ExecContext(ctx, `DELETE FROM ssh_identity_changes WHERE device_id=?`, dev.ID); err != nil {
			return HostKeyObservation{}, err
		}
		if err = tx.Commit(); err != nil {
			return HostKeyObservation{}, err
		}
		return HostKeyObservation{}, keyErr
	}
	inserted, err := tx.ExecContext(ctx, `INSERT INTO known_hosts(device_id,key_type,public_key,fingerprint,pinned_at) VALUES(?,?,?,?,?) ON CONFLICT(device_id) DO NOTHING`, dev.ID, key.Type(), raw, ssh.FingerprintSHA256(key), now())
	if err != nil {
		return HostKeyObservation{}, err
	}
	insertCount, err := inserted.RowsAffected()
	if err != nil {
		return HostKeyObservation{}, err
	}
	var pinned string
	if err = tx.QueryRowContext(ctx, `SELECT public_key FROM known_hosts WHERE device_id=?`, dev.ID).Scan(&pinned); err != nil {
		return HostKeyObservation{}, err
	}
	if pinned == raw {
		_, err = tx.ExecContext(ctx, `DELETE FROM ssh_identity_changes WHERE device_id=?`, dev.ID)
	} else {
		_, err = tx.ExecContext(ctx, `INSERT INTO ssh_identity_changes(device_id,token,old_key,new_key,observed_at) VALUES(?,lower(hex(randomblob(16))),?,?,?)
   ON CONFLICT(device_id) DO UPDATE SET token=excluded.token,old_key=excluded.old_key,new_key=excluded.new_key,observed_at=excluded.observed_at
   WHERE ssh_identity_changes.old_key<>excluded.old_key OR ssh_identity_changes.new_key<>excluded.new_key`, dev.ID, pinned, raw, now())
	}
	if err != nil {
		return HostKeyObservation{}, err
	}
	if err = tx.Commit(); err != nil {
		return HostKeyObservation{}, err
	}
	return HostKeyObservation{PinnedKey: pinned, FirstContact: insertCount == 1}, nil
}

func (s *Store) SSHIdentityChange(ctx context.Context, id int64) (*SSHIdentityChange, error) {
	var c SSHIdentityChange
	var old, new string
	err := s.db.QueryRowContext(ctx, `SELECT c.token,c.old_key,c.new_key,c.observed_at,d.address,d.port FROM ssh_identity_changes c JOIN devices d ON d.id=c.device_id JOIN known_hosts k ON k.device_id=c.device_id AND k.public_key=c.old_key WHERE c.device_id=?`, id).Scan(&c.Token, &old, &new, &c.ObservedAt, &c.Address, &c.Port)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	a, err := hostPublicKey(old)
	if err != nil {
		return nil, err
	}
	b, err := hostPublicKey(new)
	if err != nil {
		return nil, err
	}
	c.OldFingerprint = ssh.FingerprintSHA256(a)
	c.NewFingerprint = ssh.FingerprintSHA256(b)
	c.KeyType = b.Type()
	return &c, nil
}

// TrustSSHIdentity changes the exact observed key, never clearing the pin.
// Evidence invalidation and the audit entry commit with the replacement.
func (s *Store) TrustSSHIdentity(ctx context.Context, id int64, token, actor string) error {
	if token == "" || strings.TrimSpace(actor) == "" {
		return ErrSSHIdentityChanged
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, trustSSHDeviceLock, id); err != nil {
		return err
	}
	var old, new string
	err = tx.QueryRowContext(ctx, `SELECT c.old_key,c.new_key FROM ssh_identity_changes c JOIN known_hosts k ON k.device_id=c.device_id AND k.public_key=c.old_key WHERE c.device_id=? AND c.token=?`, id, token).Scan(&old, &new)
	if err == sql.ErrNoRows {
		return ErrSSHIdentityChanged
	}
	if err != nil {
		return err
	}
	a, err := hostPublicKey(old)
	if err != nil {
		return err
	}
	b, err := hostPublicKey(new)
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE known_hosts SET key_type=?,public_key=?,fingerprint=?,pinned_at=? WHERE device_id=?`, b.Type(), new, ssh.FingerprintSHA256(b), now(), id); err != nil {
		return err
	}
	detail, _ := json.Marshal(map[string]string{"old_fingerprint": ssh.FingerprintSHA256(a), "new_fingerprint": ssh.FingerprintSHA256(b)})
	if _, err = tx.ExecContext(ctx, `INSERT INTO audit_log(at,actor,action,device_id,detail,mutating) VALUES(?,?,'device.trust-hostkey',?,?,1)`, now(), actor, id, string(detail)); err != nil {
		return err
	}
	return tx.Commit()
}
