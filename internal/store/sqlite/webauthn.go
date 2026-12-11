package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

// Passkey is one registered WebAuthn credential.
type Passkey struct {
	ID              int64
	UserID          int64
	Nickname        string
	CredentialID    []byte
	PublicKey       []byte
	AttestationType string
	Transports      []string
	AAGUID          []byte
	SignCount       uint32
	BackupEligible  bool
	BackupState     bool
	// SecondFactorOnly marks a security-key registration (gosec2fa v0.5.0):
	// it completes the 2FA step after a password but never a discoverable
	// login. The registration contract decides the kind, so it lives with
	// the credential row. false = full passkey.
	SecondFactorOnly bool
	CreatedAt        time.Time
	LastUsed         time.Time // zero = never
}

// UserHandle returns a user's opaque WebAuthn id.
func (s *Store) UserHandle(ctx context.Context, userID int64) ([]byte, error) {
	var h []byte
	err := s.db.QueryRowContext(ctx, `SELECT user_handle FROM users WHERE id = ?`, userID).Scan(&h)
	return h, err
}

// UserByHandle resolves a passkey assertion's user handle to its account.
func (s *Store) UserByHandle(ctx context.Context, handle []byte) (User, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, username, password_hash, role, disabled, session_epoch, created_at, updated_at, last_login_at
		 FROM users WHERE user_handle = ?`, handle)
	return scanUser(row)
}

// AddPasskey stores a freshly registered credential.
func (s *Store) AddPasskey(ctx context.Context, p Passkey) (int64, error) {
	tr, err := json.Marshal(p.Transports)
	if err != nil {
		return 0, err
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO webauthn_credentials
		 (user_id, nickname, credential_id, public_key, attestation_type, transports, aaguid,
		  sign_count, backup_eligible, backup_state, second_factor_only, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.UserID, p.Nickname, p.CredentialID, p.PublicKey, p.AttestationType, string(tr), p.AAGUID,
		p.SignCount, boolInt(p.BackupEligible), boolInt(p.BackupState), boolInt(p.SecondFactorOnly), now())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListPasskeys returns a user's credentials, newest first.
func (s *Store) ListPasskeys(ctx context.Context, userID int64) ([]Passkey, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, user_id, nickname, credential_id, public_key, attestation_type, transports, aaguid,
		        sign_count, backup_eligible, backup_state, second_factor_only, created_at, last_used_at
		 FROM webauthn_credentials WHERE user_id = ? ORDER BY id DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Passkey
	for rows.Next() {
		p, err := scanPasskey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// PasskeyByCredentialID resolves an assertion's raw credential id.
func (s *Store) PasskeyByCredentialID(ctx context.Context, credID []byte) (Passkey, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, user_id, nickname, credential_id, public_key, attestation_type, transports, aaguid,
		        sign_count, backup_eligible, backup_state, second_factor_only, created_at, last_used_at
		 FROM webauthn_credentials WHERE credential_id = ?`, credID)
	return scanPasskey(row)
}

// CountPasskeys reports how many credentials a user has registered.
func (s *Store) CountPasskeys(ctx context.Context, userID int64) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM webauthn_credentials WHERE user_id = ?`, userID).Scan(&n)
	return n, err
}

// TouchPasskey records a successful assertion: the signature counter and the
// last-used time. A counter that fails to advance is the caller's problem to
// detect (see the clone check in the API layer).
func (s *Store) TouchPasskey(ctx context.Context, id int64, signCount uint32) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE webauthn_credentials SET sign_count = ?, last_used_at = ? WHERE id = ?`,
		signCount, now(), id)
	return err
}

// RenamePasskey sets a credential's nickname (scoped to its owner).
func (s *Store) RenamePasskey(ctx context.Context, id, userID int64, nickname string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE webauthn_credentials SET nickname = ? WHERE id = ? AND user_id = ?`, nickname, id, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("no such passkey")
	}
	return nil
}

// DeletePasskey removes a credential (scoped to its owner).
func (s *Store) DeletePasskey(ctx context.Context, id, userID int64) error {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM webauthn_credentials WHERE id = ? AND user_id = ?`, id, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("no such passkey")
	}
	return nil
}

// DeleteUserPasskeys drops every credential of a user (CLI reset-2fa).
func (s *Store) DeleteUserPasskeys(ctx context.Context, userID int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM webauthn_credentials WHERE user_id = ?`, userID)
	return err
}

func scanPasskey(row interface{ Scan(...any) error }) (Passkey, error) {
	var p Passkey
	var tr, created string
	var lastUsed sql.NullString
	var backupEligible, backupState, secondFactorOnly int
	if err := row.Scan(&p.ID, &p.UserID, &p.Nickname, &p.CredentialID, &p.PublicKey,
		&p.AttestationType, &tr, &p.AAGUID, &p.SignCount, &backupEligible, &backupState,
		&secondFactorOnly, &created, &lastUsed); err != nil {
		return Passkey{}, err
	}
	if err := json.Unmarshal([]byte(tr), &p.Transports); err != nil {
		return Passkey{}, err
	}
	p.BackupEligible = backupEligible != 0
	p.BackupState = backupState != 0
	p.SecondFactorOnly = secondFactorOnly != 0
	p.CreatedAt, _ = time.Parse(time.RFC3339, created)
	p.LastUsed = parseTime(lastUsed)
	return p, nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
