package fleet

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

// CredentialSpec is the material for a credential: the SSH username plus a
// password and/or a private key (with optional passphrase). At least one of
// Password/KeyPEM is required.
type CredentialSpec struct {
	Username string
	Password string
	KeyPEM   string
	KeyPass  string
}

func (c CredentialSpec) secretJSON() ([]byte, error) {
	if c.Password == "" && c.KeyPEM == "" {
		return nil, fmt.Errorf("credential needs a password or a private key")
	}
	sec := credentialSecret{Password: c.Password, KeyPEM: c.KeyPEM, KeyPass: c.KeyPass}
	return json.Marshal(sec)
}

// CreateCredential stores a new sealed credential and returns its id. The
// ciphertext's AAD binds to the row id, which SQLite only assigns on insert —
// so the row is created with a placeholder first, then sealed and updated.
func CreateCredential(ctx context.Context, st *sqlite.Store, box *secret.Box, name string, spec CredentialSpec) (int64, error) {
	blob, err := spec.secretJSON()
	if err != nil {
		return 0, err
	}
	id, err := st.CreateCredential(ctx, name, spec.Username, []byte{})
	if err != nil {
		return 0, err
	}
	sealed, err := box.Seal(blob, secret.CredentialAAD(id))
	if err != nil {
		return 0, err
	}
	if err := st.SetCredentialCipher(ctx, id, sealed); err != nil {
		return 0, err
	}
	return id, nil
}

// UpdateCredentialSecret rotates an existing credential's username and secret
// material in place (same row id, so devices referencing it are unaffected).
func UpdateCredentialSecret(ctx context.Context, st *sqlite.Store, box *secret.Box, id int64, spec CredentialSpec) error {
	blob, err := spec.secretJSON()
	if err != nil {
		return err
	}
	sealed, err := box.Seal(blob, secret.CredentialAAD(id))
	if err != nil {
		return err
	}
	return st.UpdateCredential(ctx, id, spec.Username, sealed)
}

// AddDeviceParams registers one device. Credential selection, in precedence
// order: CredentialID reuses an existing credential; otherwise, a non-empty
// Credential.Username creates a new one named CredentialName (default: the
// device name); otherwise the device is created without a credential (it can
// be assigned later, but cannot be dialed until then).
type AddDeviceParams struct {
	Name     string
	Address  string
	Port     int
	Tags     []string
	GroupIDs []int64

	CredentialID   int64
	CredentialName string
	Credential     CredentialSpec
}

// AddDevice registers a device, creating its credential when requested —
// the single implementation behind the CLI's `device add` and the REST
// POST /devices.
func AddDevice(ctx context.Context, st *sqlite.Store, box *secret.Box, p AddDeviceParams) (deviceID, credentialID int64, err error) {
	if p.Name == "" || p.Address == "" {
		return 0, 0, fmt.Errorf("device name and address are required")
	}
	if p.Port == 0 {
		p.Port = 22
	}
	var credential *sqlite.DeviceCredential
	if p.CredentialID == 0 && p.Credential.Username != "" {
		if box == nil {
			return 0, 0, fmt.Errorf("creating a credential requires the master key")
		}
		blob, err := p.Credential.secretJSON()
		if err != nil {
			return 0, 0, err
		}
		name := p.CredentialName
		if name == "" {
			name = p.Name
		}
		credential = &sqlite.DeviceCredential{Name: name, Username: p.Credential.Username, Seal: func(id int64) ([]byte, error) {
			return box.Seal(blob, secret.CredentialAAD(id))
		}}
	}
	return st.RegisterDevice(ctx, domain.Device{
		Name: p.Name, Address: p.Address, Port: p.Port, CredentialID: p.CredentialID, Tags: p.Tags,
	}, p.GroupIDs, credential)
}
