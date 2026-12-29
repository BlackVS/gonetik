// Package sqlite is Gonetik's persistence layer: one SQLite database in WAL
// mode with embedded migrations. Writes are serialized through a single
// connection — the simplest way to never see SQLITE_BUSY (revisit if write
// volume ever demands more).
package sqlite

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/stateaccess"
)

//go:embed migrations/*.sql
var migrations embed.FS

// Store wraps the database handle.
type Store struct {
	db      *sql.DB
	owner   *stateaccess.Owner
	dataDir string
}

func (s *Store) BlobWork(ctx context.Context) (*stateaccess.Guard, error) {
	return s.owner.BlobWork(ctx)
}

func (s *Store) ExternalCopyLock(ctx context.Context) (*stateaccess.Guard, error) {
	return s.owner.ExternalCopy(ctx)
}

func (s *Store) TryExternalCopyLock(ctx context.Context) (*stateaccess.Guard, error) {
	return s.owner.TryExternalCopy(ctx)
}

// Open opens (creating if needed) the database at path and applies pending
// migrations.
func Open(path string) (*Store, error) {
	return openOwned(context.Background(), path, false)
}

// OpenForRotation requires every ordinary state owner to have stopped.
func OpenForRotation(ctx context.Context, path string) (*Store, error) {
	return openOwned(ctx, path, true)
}

func openOwned(ctx context.Context, path string, exclusive bool) (*Store, error) {
	return openEditionOwned(ctx, path, exclusive, "")
}

// OpenEdition refuses an unconfirmed edition change before migrations run.
func OpenEdition(path, edition string) (*Store, error) {
	return openEditionOwned(context.Background(), path, false, edition)
}

func openEditionOwned(ctx context.Context, path string, exclusive bool, edition string) (*Store, error) {
	owner, err := stateaccess.Open(ctx, filepath.Dir(path), exclusive)
	if err != nil {
		return nil, err
	}
	dsn := "file:" + path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		owner.Close()
		return nil, err
	}
	db.SetMaxOpenConns(1)
	dataDir, err := filepath.Abs(filepath.Dir(path))
	if err != nil {
		db.Close()
		owner.Close()
		return nil, err
	}
	s := &Store{db: db, owner: owner, dataDir: dataDir}
	if edition != "" {
		if err := checkInstallationEdition(ctx, db, edition); err != nil {
			s.Close()
			return nil, err
		}
	}
	if err := s.migrate(); err != nil {
		s.Close()
		return nil, err
	}
	if edition != "" {
		if _, err := db.ExecContext(ctx, `INSERT OR IGNORE INTO installation_edition(id,edition) VALUES(1,?)`, edition); err != nil {
			s.Close()
			return nil, err
		}
	}
	return s, nil
}

// Close closes the database.
func (s *Store) Close() error {
	err := s.db.Close()
	if s.owner != nil {
		err = errors.Join(err, s.owner.Close())
	}
	return err
}

func (s *Store) migrate() error {
	if err := checkKnownSchema(context.Background(), s.db); err != nil {
		return err
	}
	if _, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (
		version TEXT PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		return err
	}
	names, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		return err
	}
	sort.Strings(names)
	for _, name := range names {
		version := strings.TrimSuffix(strings.TrimPrefix(name, "migrations/"), ".sql")
		var n int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE version = ?`, version).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			continue
		}
		body, err := migrations.ReadFile(name)
		if err != nil {
			return err
		}
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(string(body)); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %s: %w", version, err)
		}
		if _, err := tx.Exec(`INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`,
			version, now()); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

func now() string { return time.Now().UTC().Format(time.RFC3339) }

func parseTime(s sql.NullString) time.Time {
	if !s.Valid {
		return time.Time{}
	}
	t, _ := time.Parse(time.RFC3339, s.String)
	return t
}

// --- credentials ---

// CreateCredential stores a credential row; sealed is the AES-GCM ciphertext
// of the secret JSON, produced by internal/secret with AAD bound to the row's
// id (see secret.CredentialAAD). Since the id isn't known until after insert,
// callers pass a placeholder here and follow up with SetCredentialCipher.
func (s *Store) CreateCredential(ctx context.Context, name, username string, sealed []byte) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO credentials (name, username, secret_ciphertext, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?)`, name, username, sealed, now(), now())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// SetCredentialCipher overwrites a credential's sealed secret. Used right
// after CreateCredential once the row id is known, so the ciphertext's AAD
// can bind to that id rather than the (mutable-in-principle) name.
func (s *Store) SetCredentialCipher(ctx context.Context, id int64, sealed []byte) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE credentials SET secret_ciphertext = ?, updated_at = ? WHERE id = ?`, sealed, now(), id)
	return err
}

// CredentialCipher returns the username and sealed secret for a credential.
func (s *Store) CredentialCipher(ctx context.Context, id int64) (name, username string, sealed []byte, err error) {
	err = s.db.QueryRowContext(ctx,
		`SELECT name, username, secret_ciphertext FROM credentials WHERE id = ?`, id).
		Scan(&name, &username, &sealed)
	return
}

// SealedSecret is a row id, name, and sealed value, for master-key rotation.
// Name is carried so rotation can fall back to the legacy name-bound AAD for
// rows sealed before the id-bound scheme.
type SealedSecret struct {
	ID     int64
	Name   string
	Sealed []byte
}

// CredentialInfo is a credential's metadata — never the secret material.
type CredentialInfo struct {
	ID        int64
	Name      string
	Username  string
	Devices   int // how many devices reference it
	CreatedAt time.Time
	UpdatedAt time.Time
}

// ListCredentials returns all credentials' metadata with reference counts.
func (s *Store) ListCredentials(ctx context.Context) ([]CredentialInfo, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT c.id, c.name, c.username, COUNT(d.id), c.created_at, c.updated_at
		 FROM credentials c
		 LEFT JOIN devices d ON d.credential_id = c.id
		 GROUP BY c.id ORDER BY c.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CredentialInfo
	for rows.Next() {
		var c CredentialInfo
		var created, updated string
		if err := rows.Scan(&c.ID, &c.Name, &c.Username, &c.Devices, &created, &updated); err != nil {
			return nil, err
		}
		c.CreatedAt, _ = time.Parse(time.RFC3339, created)
		c.UpdatedAt, _ = time.Parse(time.RFC3339, updated)
		out = append(out, c)
	}
	return out, rows.Err()
}

// CredentialName reads display metadata without loading the encrypted secret.
func (s *Store) CredentialName(ctx context.Context, id int64) (string, error) {
	var name string
	err := s.db.QueryRowContext(ctx, `SELECT name FROM credentials WHERE id = ?`, id).Scan(&name)
	return name, err
}

// CredentialByName resolves a credential id by unique name.
func (s *Store) CredentialByName(ctx context.Context, name string) (int64, error) {
	var id int64
	err := s.db.QueryRowContext(ctx, `SELECT id FROM credentials WHERE name = ?`, name).Scan(&id)
	if err == sql.ErrNoRows {
		return 0, fmt.Errorf("no credential named %q", name)
	}
	return id, err
}

// DevicesUsingCredential counts devices referencing a credential.
func (s *Store) DevicesUsingCredential(ctx context.Context, id int64) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM devices WHERE credential_id = ?`, id).Scan(&n)
	return n, err
}

// UpdateCredential changes a credential's username and/or sealed secret in
// one transaction — a failed update never leaves the two out of sync (a new
// username paired with the old secret, or vice versa). An empty username or
// nil sealed leaves that part unchanged.
func (s *Store) UpdateCredential(ctx context.Context, id int64, username string, sealed []byte) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if username != "" {
		if _, err := tx.ExecContext(ctx,
			`UPDATE credentials SET username = ?, updated_at = ? WHERE id = ?`, username, now(), id); err != nil {
			tx.Rollback()
			return err
		}
	}
	if sealed != nil {
		if _, err := tx.ExecContext(ctx,
			`UPDATE credentials SET secret_ciphertext = ?, updated_at = ? WHERE id = ?`, sealed, now(), id); err != nil {
			tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

// DeleteCredential removes a credential. Callers must first confirm no
// device references it (DevicesUsingCredential) — the FK would reject the
// delete anyway, but the caller owns the friendly error.
func (s *Store) DeleteCredential(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM credentials WHERE id = ?`, id)
	return err
}

// ListCredentialCiphers returns every credential's row id, name, and sealed
// secret, for master-key rotation to re-seal them under a new key.
func (s *Store) ListCredentialCiphers(ctx context.Context) ([]SealedSecret, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, secret_ciphertext FROM credentials`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SealedSecret
	for rows.Next() {
		var c SealedSecret
		if err := rows.Scan(&c.ID, &c.Name, &c.Sealed); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// --- devices ---

// CreateDevice inserts a device and returns its id.
func (s *Store) CreateDevice(ctx context.Context, d domain.Device) (int64, error) {
	id, _, err := s.RegisterDevice(ctx, d, nil, nil)
	return id, err
}

func nullID(id int64) any {
	if id == 0 {
		return nil
	}
	return id
}

const deviceCols = `id, instance_id, name, address, port, driver, COALESCE(credential_id, 0), status, tags,
	os_version, board, serial, arch, last_seen_at, latest_version, update_available,
	update_checked_at, audit_fingerprint, created_at, updated_at, update_channel, firmware_current, firmware_available, firmware_last_known`

func scanDevice(row interface{ Scan(...any) error }) (domain.Device, error) {
	var d domain.Device
	var tags string
	var lastSeen, updateChecked sql.NullString
	var created, updated string
	err := row.Scan(&d.ID, &d.InstanceID, &d.Name, &d.Address, &d.Port, &d.Driver, &d.CredentialID,
		&d.Status, &tags, &d.OSVersion, &d.Board, &d.Serial, &d.Arch,
		&lastSeen, &d.LatestVersion, &d.UpdateAvailable, &updateChecked, &d.AuditFingerprint, &created, &updated, &d.UpdateChannel, &d.FirmwareCurrent, &d.FirmwareAvailable, &d.FirmwareLastKnown)
	if err != nil {
		return d, err
	}
	if err := json.Unmarshal([]byte(tags), &d.Tags); err != nil {
		return d, fmt.Errorf("device %d tags: %w", d.ID, err)
	}
	d.LastSeen = parseTime(lastSeen)
	d.UpdateCheckedAt = parseTime(updateChecked)
	d.CreatedAt, _ = time.Parse(time.RFC3339, created)
	d.UpdatedAt, _ = time.Parse(time.RFC3339, updated)
	return d, nil
}

// GetDevice fetches one device by id.
func (s *Store) GetDevice(ctx context.Context, id int64) (domain.Device, error) {
	return scanDevice(s.db.QueryRowContext(ctx,
		`SELECT `+deviceCols+` FROM devices WHERE id = ?`, id))
}

// DeviceByName fetches one device by unique name.
func (s *Store) DeviceByName(ctx context.Context, name string) (domain.Device, error) {
	return scanDevice(s.db.QueryRowContext(ctx,
		`SELECT `+deviceCols+` FROM devices WHERE name = ?`, name))
}

// ListDevices returns all devices ordered by name.
func (s *Store) ListDevices(ctx context.Context) ([]domain.Device, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+deviceCols+` FROM devices ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Device
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// SQLite evaluates all assignments against the previous row. Move a lost
// reading to history atomically, never carrying the old offer forward.
const firmwareColumns = `firmware_last_known = CASE WHEN ? THEN ''
    ELSE COALESCE(NULLIF(firmware_current, ''), firmware_last_known) END,
    firmware_current = ?, firmware_available = ?`

// UpdateDeviceFacts records a successful connect: facts + status=up.
func (s *Store) UpdateDeviceFacts(ctx context.Context, id int64, f domain.Device) error {
	return s.RecordDeviceFacts(ctx, id, f, false)
}

// RecordDeviceFacts also handles a positive indication of unsupported hardware.
func (s *Store) RecordDeviceFacts(ctx context.Context, id int64, f domain.Device, unsupported bool) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE devices SET status = ?, os_version = ?, board = ?, serial = ?, arch = ?,
		 `+firmwareColumns+`,
		 latest_version = CASE WHEN os_version = ? THEN latest_version ELSE '' END,
		 update_available = CASE WHEN os_version = ? THEN update_available ELSE 0 END,
		 update_channel = CASE WHEN os_version = ? THEN update_channel ELSE '' END,
		 update_checked_at = CASE WHEN os_version = ? THEN update_checked_at END,
		 last_seen_at = ?, updated_at = ? WHERE id = ?`,
		domain.StatusUp, f.OSVersion, f.Board, f.Serial, f.Arch, unsupported || f.FirmwareCurrent != "", f.FirmwareCurrent, f.FirmwareAvailable,
		f.OSVersion, f.OSVersion, f.OSVersion, f.OSVersion, now(), now(), id)
	return err
}

// SetDeviceStatus records a reachability outcome.
func (s *Store) SetDeviceStatus(ctx context.Context, id int64, st domain.DeviceStatus) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE devices SET status = ?, updated_at = ? WHERE id = ?`, st, now(), id)
	return err
}

// SetDeviceTags replaces a device's tags.
func (s *Store) SetDeviceTags(ctx context.Context, id int64, tags []string) error {
	b, err := json.Marshal(tags)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx,
		`UPDATE devices SET tags = ?, updated_at = ? WHERE id = ?`, string(b), now(), id)
	return err
}

// DeviceBlobIDs returns the blob-store ids of a device's binary backups.
// Callers fetch these BEFORE DeleteDevice: the delete cascade removes the
// binary_backups rows, after which the on-disk blobs are untraceable.
func (s *Store) DeviceBlobIDs(ctx context.Context, id int64) ([]string, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT blob_id FROM binary_backups WHERE device_id = ?`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var b string
		if err := rows.Scan(&b); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// DeviceUsage reports what a device-remove dry run would discard.
func (s *Store) DeviceUsage(ctx context.Context, id int64) (snapshots, backups, backupBytes int64, err error) {
	if err = s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM config_snapshots WHERE device_id = ?`, id).Scan(&snapshots); err != nil {
		return
	}
	err = s.db.QueryRowContext(ctx,
		`SELECT COUNT(*), COALESCE(SUM(size_bytes), 0) FROM binary_backups WHERE device_id = ?`, id).
		Scan(&backups, &backupBytes)
	return
}

// DeviceActiveOperation reports a running campaign or an applying change plan
// the device is part of ("" if none) — removal is refused while one is live.
func (s *Store) DeviceActiveOperation(ctx context.Context, id int64) (string, error) {
	var desc string
	err := s.db.QueryRowContext(ctx,
		`SELECT 'campaign ' || c.id || ' (' || c.state || ')'
		 FROM update_campaigns c
		 JOIN update_campaign_devices d ON d.campaign_id = c.id
		 WHERE d.device_id = ? AND c.state IN ('canary', 'canary_soak', 'rolling')
		 LIMIT 1`, id).Scan(&desc)
	if err == nil {
		return desc, nil
	}
	if err != sql.ErrNoRows {
		return "", err
	}
	err = s.db.QueryRowContext(ctx,
		`SELECT 'change plan ' || p.id || ' (applying)'
		 FROM change_plans p
		 JOIN change_plan_devices d ON d.plan_id = p.id
		 WHERE d.device_id = ? AND p.state = 'applying'
		 LIMIT 1`, id).Scan(&desc)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return desc, err
}

// DeleteDevice removes a device row; foreign-key cascades take its snapshots,
// binary-backup rows, pinned host key, group memberships, WireGuard
// profiles/peers, and job runs with it. The device_locks lease has no cascade
// (and may be held by the deleting operation itself), so it is cleared here
// in the same transaction.
func (s *Store) deleteDevice(ctx context.Context, id int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM device_locks WHERE device_id = ?`, id); err != nil {
		tx.Rollback()
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM devices WHERE id = ?`, id); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

// SetDeviceUpdateStatus records the outcome of an update check: the latest
// version the device's channel offers and whether it differs from installed.
// Version-only results discard firmware metadata from the previous OS bundle.
func (s *Store) SetDeviceUpdateStatus(ctx context.Context, id int64, latest string, available bool) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE devices SET latest_version = ?, update_available = ?, update_checked_at = ?, firmware_last_known = COALESCE(NULLIF(firmware_current, ''), firmware_last_known), firmware_current = '', firmware_available = '',
		 updated_at = ? WHERE id = ?`, latest, available, now(), now(), id)
	return err
}

// RecordDeviceUpdateCheck records the versions observed together by a live check.
func (s *Store) RecordDeviceUpdateCheck(ctx context.Context, id int64, installed, latest, channel, firmware, firmwareAvailable string, available bool) error {
	return s.RecordDeviceVersions(ctx, id, domain.Device{OSVersion: installed, LatestVersion: latest, UpdateChannel: channel, FirmwareCurrent: firmware, FirmwareAvailable: firmwareAvailable, UpdateAvailable: available}, false)
}

// RecordDeviceVersions records package and firmware evidence in one observation.
func (s *Store) RecordDeviceVersions(ctx context.Context, id int64, f domain.Device, unsupported bool) error {
	_, err := s.db.ExecContext(ctx, `UPDATE devices SET os_version = ?, latest_version = ?, update_channel = ?, `+firmwareColumns+`,
        update_available = ?, update_checked_at = ?, updated_at = ? WHERE id = ?`,
		f.OSVersion, f.LatestVersion, f.UpdateChannel, unsupported || f.FirmwareCurrent != "", f.FirmwareCurrent, f.FirmwareAvailable, f.UpdateAvailable, now(), now(), id)
	return err
}

// SetDeviceAuditFingerprint records the digest of a device's active findings at
// its last scheduled audit, so the next one can notify only on a change.
func (s *Store) SetDeviceAuditFingerprint(ctx context.Context, id int64, fp string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE devices SET audit_fingerprint = ?, updated_at = ? WHERE id = ?`, fp, now(), id)
	return err
}

// SetDeviceAddress changes a device's address/port. The pinned host key is
// left intact (same device, same key); pass port 0 to keep the current port.
func (s *Store) SetDeviceAddress(ctx context.Context, id int64, address string, port int) error {
	if port > 0 {
		_, err := s.db.ExecContext(ctx,
			`UPDATE devices SET address = ?, port = ?, updated_at = ? WHERE id = ?`, address, port, now(), id)
		return err
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE devices SET address = ?, updated_at = ? WHERE id = ?`, address, now(), id)
	return err
}

// EditDeviceEndpoint commits the web edit and audit together, only for the
// same device instance and endpoint the administrator reviewed.
func (s *Store) EditDeviceEndpoint(ctx context.Context, old domain.Device, address string, port int, actor string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `UPDATE devices SET address=?, port=?, updated_at=?
		WHERE id=? AND instance_id=? AND address=? AND port=?`,
		address, port, now(), old.ID, old.InstanceID, old.Address, old.Port)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return fmt.Errorf("device endpoint changed")
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit_log(at,actor,action,device_id,detail,mutating)
		VALUES(?,?,'device.set-address',?,'{}',1)`, now(), actor, old.ID); err != nil {
		return err
	}
	return tx.Commit()
}

// --- known hosts (TOFU pinning) ---

// KnownHostKey returns the pinned host key for a device ("" if none yet).
func (s *Store) KnownHostKey(ctx context.Context, deviceID int64) (string, error) {
	var key string
	err := s.db.QueryRowContext(ctx,
		`SELECT public_key FROM known_hosts WHERE device_id = ?`, deviceID).Scan(&key)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return key, err
}

// PinHostKey stores a device's host key on first contact.
func (s *Store) PinHostKey(ctx context.Context, deviceID int64, keyType, publicKey, fingerprint string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO known_hosts (device_id, key_type, public_key, fingerprint, pinned_at)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(device_id) DO UPDATE SET key_type = excluded.key_type,
		   public_key = excluded.public_key, fingerprint = excluded.fingerprint,
		   pinned_at = excluded.pinned_at`,
		deviceID, keyType, publicKey, fingerprint, now())
	return err
}

// UnpinHostKey removes a device's pinned key so the next connect re-pins
// (the explicit re-trust step after a legitimate reinstall).
func (s *Store) UnpinHostKey(ctx context.Context, deviceID int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM known_hosts WHERE device_id = ?`, deviceID)
	return err
}

// --- api tokens ---

// CreateToken stores a token's sha256 hex hash and scopes. A nil expiresAt
// means the token never expires.
func (s *Store) CreateToken(ctx context.Context, name, hash string, scopes []string, expiresAt *time.Time) error {
	sc, err := json.Marshal(scopes)
	if err != nil {
		return err
	}
	var exp any
	if expiresAt != nil {
		exp = expiresAt.UTC().Format(time.RFC3339)
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO api_tokens (name, token_hash, scopes, expires_at, created_at) VALUES (?, ?, ?, ?, ?)`,
		name, hash, string(sc), exp, now())
	return err
}

// TokenInfo is a token's metadata — never the hash or the secret.
type TokenInfo struct {
	Agent     bool `json:"-"`
	ID        int64
	Name      string
	Scopes    []string
	ExpiresAt time.Time // zero = never
	CreatedAt time.Time
	LastUsed  time.Time // zero = never used
}

// ListTokens returns all tokens' metadata, ordered by name.
func (s *Store) ListTokens(ctx context.Context) ([]TokenInfo, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, name, scopes, expires_at, created_at, last_used_at, token_hash LIKE 'agent:%' FROM api_tokens ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TokenInfo
	for rows.Next() {
		var t TokenInfo
		var sc, created string
		var expires, lastUsed sql.NullString
		if err := rows.Scan(&t.ID, &t.Name, &sc, &expires, &created, &lastUsed, &t.Agent); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(sc), &t.Scopes); err != nil {
			return nil, err
		}
		t.ExpiresAt = parseTime(expires)
		t.LastUsed = parseTime(lastUsed)
		t.CreatedAt, _ = time.Parse(time.RFC3339, created)
		out = append(out, t)
	}
	return out, rows.Err()
}

// DeleteToken revokes a token by name.
func (s *Store) DeleteToken(ctx context.Context, name string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM api_tokens WHERE name = ?`, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("no token named %q", name)
	}
	return nil
}

// TokenByHash resolves a presented token hash to its name and scopes.
func (s *Store) TokenByHash(ctx context.Context, hash string) (name string, scopes []string, err error) {
	var sc string
	var expires sql.NullString
	err = s.db.QueryRowContext(ctx,
		`SELECT name, scopes, expires_at FROM api_tokens WHERE token_hash = ?`, hash).
		Scan(&name, &sc, &expires)
	if err != nil {
		return "", nil, err
	}
	if expires.Valid {
		if t, perr := time.Parse(time.RFC3339, expires.String); perr == nil && time.Now().After(t) {
			return "", nil, fmt.Errorf("token %s expired", name)
		}
	}
	if err := json.Unmarshal([]byte(sc), &scopes); err != nil {
		return "", nil, err
	}
	_, _ = s.db.ExecContext(ctx,
		`UPDATE api_tokens SET last_used_at = ? WHERE token_hash = ?`, now(), hash)
	return name, scopes, nil
}

// TokenScopesByName reports whether a token still exists and is unexpired,
// and its current scopes. This is how a browser session minted from a token
// is re-validated per request — so revoking a token also kills the live
// sessions it minted, not just future logins.
func (s *Store) TokenScopesByName(ctx context.Context, name string) ([]string, error) {
	var sc string
	var expires sql.NullString
	err := s.db.QueryRowContext(ctx,
		`SELECT scopes, expires_at FROM api_tokens WHERE name = ? AND token_hash NOT LIKE 'agent:%'`, name).
		Scan(&sc, &expires)
	if err != nil {
		return nil, err
	}
	if expires.Valid {
		if t, perr := time.Parse(time.RFC3339, expires.String); perr == nil && time.Now().After(t) {
			return nil, fmt.Errorf("token %s expired", name)
		}
	}
	var scopes []string
	if err := json.Unmarshal([]byte(sc), &scopes); err != nil {
		return nil, err
	}
	return scopes, nil
}

// --- audit ---

// AppendAudit writes one audit entry.
func (s *Store) AppendAudit(ctx context.Context, e domain.AuditEntry) error {
	if e.Detail == "" {
		e.Detail = "{}"
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO audit_log (at, actor, action, device_id, detail, mutating)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		now(), e.Actor, e.Action, nullID(e.DeviceID), e.Detail, e.Mutating)
	return err
}

// AuditFilter narrows a ListAudit query; zero values mean "no filter".
type AuditFilter struct {
	Actor    string
	Action   string
	DeviceID int64
	Since    time.Time
	Limit    int
}

// ListAudit returns audit entries newest first.
func (s *Store) ListAudit(ctx context.Context, f AuditFilter) ([]domain.AuditEntry, error) {
	if f.Limit <= 0 {
		f.Limit = 50
	}
	where, args := auditWhere(f)
	q := `SELECT id, at, actor, action, COALESCE(device_id, 0), detail, mutating FROM audit_log` + where +
		` ORDER BY at DESC, id DESC LIMIT ?`
	args = append(args, f.Limit)

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.AuditEntry
	for rows.Next() {
		e, err := scanAudit(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// auditWhere renders an AuditFilter's WHERE clause and its bind args (the
// Limit field is the caller's concern).
func auditWhere(f AuditFilter) (string, []any) {
	q := ` WHERE 1=1`
	var args []any
	if f.Actor != "" {
		q += ` AND actor = ?`
		args = append(args, f.Actor)
	}
	if f.Action != "" {
		q += ` AND action = ?`
		args = append(args, f.Action)
	}
	if f.DeviceID != 0 {
		q += ` AND device_id = ?`
		args = append(args, f.DeviceID)
	}
	if !f.Since.IsZero() {
		q += ` AND at >= ?`
		args = append(args, f.Since.UTC().Format(time.RFC3339))
	}
	return q, args
}

func scanAudit(row interface{ Scan(...any) error }) (domain.AuditEntry, error) {
	var e domain.AuditEntry
	var at string
	if err := row.Scan(&e.ID, &at, &e.Actor, &e.Action, &e.DeviceID, &e.Detail, &e.Mutating); err != nil {
		return e, err
	}
	e.At, _ = time.Parse(time.RFC3339, at)
	return e, nil
}

// PruneAudit deletes audit entries older than cutoff.
func (s *Store) PruneAudit(ctx context.Context, cutoff time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM audit_log WHERE at < ?`, cutoff.UTC().Format(time.RFC3339))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
