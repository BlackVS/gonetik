package sqlite

import (
	"context"
	"database/sql"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

// UpsertWGProfile inserts or updates a WireGuard profile for a device+iface,
// returning its id.
func (s *Store) UpsertWGProfile(ctx context.Context, deviceID int64, iface string, listenPort int, devicePubKey, addressCIDR, endpointHost string) (int64, error) {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO wg_profiles (device_id, iface_name, listen_port, device_public_key, address_cidr, endpoint_host)
		 VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT(device_id, iface_name) DO UPDATE SET
		   listen_port = excluded.listen_port,
		   device_public_key = excluded.device_public_key,
		   address_cidr = excluded.address_cidr,
		   endpoint_host = excluded.endpoint_host`,
		deviceID, iface, listenPort, devicePubKey, addressCIDR, endpointHost)
	if err != nil {
		return 0, err
	}
	var id int64
	err = s.db.QueryRowContext(ctx,
		`SELECT id FROM wg_profiles WHERE device_id = ? AND iface_name = ?`, deviceID, iface).Scan(&id)
	return id, err
}

// ListWGProfiles returns a device's WireGuard profiles.
func (s *Store) ListWGProfiles(ctx context.Context, deviceID int64) ([]domain.WGProfile, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, device_id, iface_name, COALESCE(listen_port,0), device_public_key, address_cidr, endpoint_host
		 FROM wg_profiles WHERE device_id = ? ORDER BY iface_name`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.WGProfile
	for rows.Next() {
		var p domain.WGProfile
		if err := rows.Scan(&p.ID, &p.DeviceID, &p.IfaceName, &p.ListenPort,
			&p.DevicePubKey, &p.AddressCIDR, &p.EndpointHost); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// InsertWGPeer records an enrolled road-warrior peer. privSealed is the
// AES-GCM ciphertext of the client's private key, or nil if not retained.
func (s *Store) InsertWGPeer(ctx context.Context, p domain.WGPeer, privSealed []byte) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO wg_peers
		   (profile_id, name, public_key, private_key_ciphertext, allowed_ips, client_address, router_peer_id, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		p.ProfileID, p.Name, p.PublicKey, privSealed, p.AllowedIPs, p.ClientAddress, p.RouterPeerID, now())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListWGPeers returns the peers under a profile.
func (s *Store) ListWGPeers(ctx context.Context, profileID int64) ([]domain.WGPeer, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, profile_id, name, public_key, allowed_ips, client_address,
		        router_peer_id, disabled, created_at
		 FROM wg_peers WHERE profile_id = ? ORDER BY id`, profileID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.WGPeer
	for rows.Next() {
		var p domain.WGPeer
		var created string
		if err := rows.Scan(&p.ID, &p.ProfileID, &p.Name, &p.PublicKey, &p.AllowedIPs,
			&p.ClientAddress, &p.RouterPeerID, &p.Disabled, &created); err != nil {
			return nil, err
		}
		p.CreatedAt, _ = time.Parse(time.RFC3339, created)
		out = append(out, p)
	}
	return out, rows.Err()
}

// WGPeerByName finds a peer by profile + name.
func (s *Store) WGPeerByName(ctx context.Context, profileID int64, name string) (domain.WGPeer, error) {
	var p domain.WGPeer
	var created string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, profile_id, name, public_key, allowed_ips, client_address, router_peer_id, disabled, created_at
		 FROM wg_peers WHERE profile_id = ? AND name = ?`, profileID, name).
		Scan(&p.ID, &p.ProfileID, &p.Name, &p.PublicKey, &p.AllowedIPs, &p.ClientAddress,
			&p.RouterPeerID, &p.Disabled, &created)
	if err == sql.ErrNoRows {
		return p, sql.ErrNoRows
	}
	if err != nil {
		return p, err
	}
	p.CreatedAt, _ = time.Parse(time.RFC3339, created)
	return p, nil
}

// DeleteWGPeer removes a peer row.
func (s *Store) DeleteWGPeer(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM wg_peers WHERE id = ?`, id)
	return err
}

// SetWGPeerDisabled records a peer's disabled state.
func (s *Store) SetWGPeerDisabled(ctx context.Context, id int64, disabled bool) error {
	_, err := s.db.ExecContext(ctx, `UPDATE wg_peers SET disabled = ? WHERE id = ?`, disabled, id)
	return err
}

// GetWGPeer fetches one enrolled peer by row id.
func (s *Store) GetWGPeer(ctx context.Context, id int64) (domain.WGPeer, error) {
	var p domain.WGPeer
	var created string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, profile_id, name, public_key, allowed_ips, client_address, router_peer_id, disabled, created_at
		 FROM wg_peers WHERE id = ?`, id).
		Scan(&p.ID, &p.ProfileID, &p.Name, &p.PublicKey, &p.AllowedIPs, &p.ClientAddress,
			&p.RouterPeerID, &p.Disabled, &created)
	if err != nil {
		return p, err
	}
	p.CreatedAt, _ = time.Parse(time.RFC3339, created)
	return p, nil
}

// GetWGProfile fetches one WireGuard profile by id.
func (s *Store) GetWGProfile(ctx context.Context, id int64) (domain.WGProfile, error) {
	var p domain.WGProfile
	err := s.db.QueryRowContext(ctx,
		`SELECT id, device_id, iface_name, COALESCE(listen_port,0), device_public_key, address_cidr, endpoint_host
		 FROM wg_profiles WHERE id = ?`, id).
		Scan(&p.ID, &p.DeviceID, &p.IfaceName, &p.ListenPort, &p.DevicePubKey, &p.AddressCIDR, &p.EndpointHost)
	return p, err
}

// WGPeerSealedKey is a retained peer's row id, name (needed to reconstruct
// its AAD — see secret.WGPeerKeyAAD), and sealed private key.
type WGPeerSealedKey struct {
	ID     int64
	Name   string
	Sealed []byte
}

// ListWGPeerSealedKeys returns every peer with a retained (non-NULL)
// private key, for master-key rotation to re-seal them under a new key.
func (s *Store) ListWGPeerSealedKeys(ctx context.Context) ([]WGPeerSealedKey, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, name, private_key_ciphertext FROM wg_peers WHERE private_key_ciphertext IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WGPeerSealedKey
	for rows.Next() {
		var p WGPeerSealedKey
		if err := rows.Scan(&p.ID, &p.Name, &p.Sealed); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// SetWGPeerSealedKey overwrites a peer's sealed private key, during
// master-key rotation.
func (s *Store) SetWGPeerSealedKey(ctx context.Context, id int64, sealed []byte) error {
	_, err := s.db.ExecContext(ctx, `UPDATE wg_peers SET private_key_ciphertext = ? WHERE id = ?`, sealed, id)
	return err
}
