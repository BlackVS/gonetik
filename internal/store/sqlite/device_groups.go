package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"

	"github.com/BlackVS/gonetik/internal/domain"
)

// DeviceCredential seals the new credential after its row ID is allocated.
// Seal must not access the store; it runs inside the registration transaction.
type DeviceCredential struct {
	Name, Username string
	Seal           func(int64) ([]byte, error)
}

// RegisterDevice commits a device, its optional new credential and memberships together.
func (s *Store) RegisterDevice(ctx context.Context, d domain.Device, groups []int64, credential *DeviceCredential) (int64, int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback()
	if credential != nil {
		if credential.Seal == nil || d.CredentialID != 0 {
			return 0, 0, fmt.Errorf("invalid new credential")
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO credentials (name, username, secret_ciphertext, created_at, updated_at) VALUES (?, ?, ?, ?, ?)`, credential.Name, credential.Username, []byte{}, now(), now())
		if err != nil {
			return 0, 0, err
		}
		d.CredentialID, err = res.LastInsertId()
		if err != nil {
			return 0, 0, err
		}
		sealed, err := credential.Seal(d.CredentialID)
		if err != nil {
			return 0, 0, err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE credentials SET secret_ciphertext = ? WHERE id = ?`, sealed, d.CredentialID); err != nil {
			return 0, 0, err
		}
	}
	tags, err := json.Marshal(d.Tags)
	if err != nil {
		return 0, 0, err
	}
	if d.Port == 0 {
		d.Port = 22
	}
	if d.Driver == "" {
		d.Driver = "routeros"
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO devices (name, address, port, driver, credential_id, tags, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, d.Name, d.Address, d.Port, d.Driver, nullID(d.CredentialID), string(tags), now(), now())
	if err != nil {
		return 0, 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, 0, err
	}
	if err = insertDeviceGroups(ctx, tx, id, groups); err != nil {
		return 0, 0, err
	}
	if err = tx.Commit(); err != nil {
		return 0, 0, err
	}
	return id, d.CredentialID, nil
}

func insertDeviceGroups(ctx context.Context, tx *sql.Tx, deviceID int64, groups []int64) error {
	seen := make(map[int64]bool)
	for _, id := range groups {
		if seen[id] {
			continue
		}
		seen[id] = true
		var kind string
		if err := tx.QueryRowContext(ctx, `SELECT kind FROM device_groups WHERE id = ?`, id).Scan(&kind); err != nil {
			if err == sql.ErrNoRows {
				return fmt.Errorf("selected group no longer exists; reload and select again")
			}
			return err
		}
		if kind == "ungrouped" {
			return ErrAutomaticGroup
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO device_group_members (group_id, device_id) VALUES (?, ?)`, id, deviceID); err != nil {
			return err
		}
	}
	return nil
}

// SetDeviceGroups replaces all explicit memberships atomically, including an empty set.
func (s *Store) SetDeviceGroups(ctx context.Context, deviceID int64, groups []int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var id int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM devices WHERE id = ?`, deviceID).Scan(&id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM device_group_members WHERE device_id = ?`, deviceID); err != nil {
		return err
	}
	if err := insertDeviceGroups(ctx, tx, deviceID, groups); err != nil {
		return err
	}
	return tx.Commit()
}

// DeviceGroupIDs returns the device's explicit memberships.
func (s *Store) DeviceGroupIDs(ctx context.Context, deviceID int64) (map[int64]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT group_id FROM device_group_members WHERE device_id = ?`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[int64]bool)
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}
