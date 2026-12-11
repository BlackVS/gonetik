package sqlite

import (
	"context"
	"crypto/rand"
	"database/sql"
	"fmt"
	"time"
)

// User is one web-UI account. The password hash leaves the store only for
// verification (UserByName); listings use ListUsers, which omits it.
type User struct {
	ID           int64
	Username     string
	PasswordHash string
	Role         string // read|admin
	Disabled     bool
	SessionEpoch int64
	CreatedAt    time.Time
	UpdatedAt    time.Time
	LastLogin    time.Time // zero = never
}

// CreateUser inserts a user; role must be read or admin. Every user gets an
// opaque WebAuthn handle at creation (the 0008 migration backfills the ones
// that predate passkeys), so a passkey can always be registered later.
func (s *Store) CreateUser(ctx context.Context, username, passwordHash, role string) (int64, error) {
	if role != "read" && role != "admin" {
		return 0, fmt.Errorf("role must be read or admin (got %q)", role)
	}
	handle := make([]byte, 16)
	if _, err := rand.Read(handle); err != nil {
		return 0, err
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO users (username, password_hash, role, user_handle, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		username, passwordHash, role, handle, now(), now())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UserByName loads a user for login verification (username is
// case-insensitive per the schema collation).
func (s *Store) UserByName(ctx context.Context, username string) (User, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, username, password_hash, role, disabled, session_epoch, created_at, updated_at, last_login_at
		 FROM users WHERE username = ?`, username)
	return scanUser(row)
}

// UserByID loads a user by id.
func (s *Store) UserByID(ctx context.Context, id int64) (User, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, username, password_hash, role, disabled, session_epoch, created_at, updated_at, last_login_at
		 FROM users WHERE id = ?`, id)
	return scanUser(row)
}

func scanUser(row interface{ Scan(...any) error }) (User, error) {
	var u User
	var disabled int
	var created, updated string
	var lastLogin sql.NullString
	if err := row.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &disabled,
		&u.SessionEpoch, &created, &updated, &lastLogin); err != nil {
		return User{}, err
	}
	u.Disabled = disabled != 0
	u.CreatedAt, _ = time.Parse(time.RFC3339, created)
	u.UpdatedAt, _ = time.Parse(time.RFC3339, updated)
	u.LastLogin = parseTime(lastLogin)
	return u, nil
}

// ListUsers returns all users ordered by name, password hashes zeroed.
func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, username, password_hash, role, disabled, session_epoch, created_at, updated_at, last_login_at
		 FROM users ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		u.PasswordHash = ""
		out = append(out, u)
	}
	return out, rows.Err()
}

// CountUsers reports how many accounts exist (zero picks the token login
// step as the web UI default).
func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

// DeleteUser removes a user by name.
func (s *Store) DeleteUser(ctx context.Context, username string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM users WHERE username = ?`, username)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("no user named %q", username)
	}
	return nil
}

// SetUserPassword replaces a user's password hash and bumps the session
// epoch so live sessions are invalidated.
func (s *Store) SetUserPassword(ctx context.Context, username, passwordHash string) error {
	return s.userUpdate(ctx, username,
		`UPDATE users SET password_hash = ?, session_epoch = session_epoch + 1, updated_at = ? WHERE username = ?`,
		passwordHash, now(), username)
}

// RehashUserPassword upgrades a hash in place after a successful login with
// outdated parameters — no epoch bump, the user's sessions stay valid.
func (s *Store) RehashUserPassword(ctx context.Context, id int64, passwordHash string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?`, passwordHash, now(), id)
	return err
}

// SetUserRole changes a user's role (read|admin).
func (s *Store) SetUserRole(ctx context.Context, username, role string) error {
	if role != "read" && role != "admin" {
		return fmt.Errorf("role must be read or admin (got %q)", role)
	}
	return s.userUpdate(ctx, username,
		`UPDATE users SET role = ?, session_epoch = session_epoch + 1, updated_at = ? WHERE username = ?`,
		role, now(), username)
}

// SetUserDisabled toggles login for a user; disabling bumps the epoch so
// live sessions die on their next request.
func (s *Store) SetUserDisabled(ctx context.Context, username string, disabled bool) error {
	d := 0
	if disabled {
		d = 1
	}
	return s.userUpdate(ctx, username,
		`UPDATE users SET disabled = ?, session_epoch = session_epoch + 1, updated_at = ? WHERE username = ?`,
		d, now(), username)
}

func (s *Store) userUpdate(ctx context.Context, username, q string, args ...any) error {
	res, err := s.db.ExecContext(ctx, q, args...)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("no user named %q", username)
	}
	return nil
}

// UserEpoch returns the live-session validation pair for one user. Sessions
// re-check it per request: a bumped epoch, a disabled flag, or a deleted row
// all kill the session.
func (s *Store) UserEpoch(ctx context.Context, id int64) (epoch int64, disabled bool, err error) {
	var d int
	err = s.db.QueryRowContext(ctx, `SELECT session_epoch, disabled FROM users WHERE id = ?`, id).Scan(&epoch, &d)
	return epoch, d != 0, err
}

// TouchUserLogin records a successful login.
func (s *Store) TouchUserLogin(ctx context.Context, id int64) {
	_, _ = s.db.ExecContext(ctx, `UPDATE users SET last_login_at = ? WHERE id = ?`, now(), id)
}

// --- second factor: TOTP ---

// UserTOTP returns a user's sealed TOTP seed, whether enrollment was
// confirmed, and the newest step already used (the replay guard).
func (s *Store) UserTOTP(ctx context.Context, id int64) (sealed []byte, confirmed bool, lastStep int64, err error) {
	var c int
	err = s.db.QueryRowContext(ctx,
		`SELECT totp_seed_sealed, totp_confirmed, totp_last_step FROM users WHERE id = ?`, id).
		Scan(&sealed, &c, &lastStep)
	return sealed, c != 0, lastStep, err
}

// SetUserTOTP stages a sealed seed as unconfirmed; ConfirmUserTOTP activates
// it once the user proves possession with a code.
func (s *Store) SetUserTOTP(ctx context.Context, id int64, sealed []byte) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE users SET totp_seed_sealed = ?, totp_confirmed = 0, totp_last_step = 0, updated_at = ? WHERE id = ?`,
		sealed, now(), id)
	return err
}

// ConfirmUserTOTP activates a staged seed.
func (s *Store) ConfirmUserTOTP(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE users SET totp_confirmed = 1, updated_at = ? WHERE id = ?`, now(), id)
	return err
}

// ClearUserTOTP removes a user's second factor and its recovery codes, and
// bumps the session epoch (this is the admin lockout escape hatch).
func (s *Store) ClearUserTOTP(ctx context.Context, id int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx,
		`UPDATE users SET totp_seed_sealed = NULL, totp_confirmed = 0, totp_last_step = 0,
		 session_epoch = session_epoch + 1, updated_at = ? WHERE id = ?`, now(), id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_recovery_codes WHERE user_id = ?`, id); err != nil {
		return err
	}
	return tx.Commit()
}

// SetTOTPLastStep advances the replay guard; the guard only moves forward.
func (s *Store) SetTOTPLastStep(ctx context.Context, id, step int64) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE users SET totp_last_step = ? WHERE id = ? AND totp_last_step < ?`, step, id, step)
	return err
}

// SealedTOTP is one user's sealed seed, for master-key rotation.
type SealedTOTP struct {
	UserID int64
	Sealed []byte
}

// ListSealedTOTP returns every stored TOTP seed so key rotation can reseal
// them (mirrors the credential and binary-backup rotation paths).
func (s *Store) ListSealedTOTP(ctx context.Context) ([]SealedTOTP, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, totp_seed_sealed FROM users WHERE totp_seed_sealed IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SealedTOTP
	for rows.Next() {
		var t SealedTOTP
		if err := rows.Scan(&t.UserID, &t.Sealed); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// SetSealedTOTP replaces one user's sealed seed (rotation only — it does not
// touch the confirmed flag or the replay guard).
func (s *Store) SetSealedTOTP(ctx context.Context, userID int64, sealed []byte) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE users SET totp_seed_sealed = ? WHERE id = ?`, sealed, userID)
	return err
}

// --- recovery codes ---

// ReplaceRecoveryCodes swaps a user's recovery codes for a fresh set.
func (s *Store) ReplaceRecoveryCodes(ctx context.Context, userID int64, hashes []string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_recovery_codes WHERE user_id = ?`, userID); err != nil {
		return err
	}
	for _, h := range hashes {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO user_recovery_codes (user_id, code_hash, created_at) VALUES (?, ?, ?)`,
			userID, h, now()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ConsumeRecoveryCode redeems a code exactly once.
func (s *Store) ConsumeRecoveryCode(ctx context.Context, userID int64, hash string) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM user_recovery_codes WHERE user_id = ? AND code_hash = ?`, userID, hash)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// CountRecoveryCodes reports how many unused codes remain.
func (s *Store) CountRecoveryCodes(ctx context.Context, userID int64) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM user_recovery_codes WHERE user_id = ?`, userID).Scan(&n)
	return n, err
}
