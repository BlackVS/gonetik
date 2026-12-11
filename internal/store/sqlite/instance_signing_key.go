package sqlite

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"

	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/deps/gosec2fa/secretbox"
)

var ErrInstanceSigningKeyMissing = errors.New("instance signing key is not initialized")

func openInstanceSigningKey(box *secret.Box, sealed []byte) (ed25519.PrivateKey, error) {
	if box == nil {
		return nil, errors.New("instance signing key requires the master key")
	}
	seed, err := box.Open(sealed, secret.InstanceSigningKeyAAD())
	defer clear(seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("cannot decrypt a valid instance signing seed")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// InstanceSigningPublicKeyFromSealed supports offline read-only recovery exports
// without opening the service store and triggering migrations.
func InstanceSigningPublicKeyFromSealed(box *secret.Box, sealed []byte) (ed25519.PublicKey, error) {
	key, err := openInstanceSigningKey(box, sealed)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	return key.Public().(ed25519.PublicKey), nil
}

func (s *Store) InstanceSigningKey(ctx context.Context, box *secret.Box) (ed25519.PrivateKey, error) {
	var sealed []byte
	err := s.db.QueryRowContext(ctx, `SELECT sealed_seed FROM instance_signing_key WHERE id=1`).Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrInstanceSigningKeyMissing
	}
	if err != nil {
		return nil, err
	}
	return openInstanceSigningKey(box, sealed)
}

// InitializeInstanceSigningKey keeps the first identity and audits its creation
// in the same transaction. Concurrent callers read the winning seed.
func (s *Store) InitializeInstanceSigningKey(ctx context.Context, box *secret.Box) (ed25519.PrivateKey, error) {
	if box == nil {
		return nil, errors.New("instance signing key requires the master key")
	}
	_, candidate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	defer clear(candidate)
	seed := candidate.Seed()
	defer clear(seed)
	sealed, err := box.Seal(seed, secret.InstanceSigningKeyAAD())
	if err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `INSERT INTO instance_signing_key(id,sealed_seed,created_at) VALUES(1,?,?) ON CONFLICT(id) DO NOTHING`, sealed, now())
	if err != nil {
		return nil, err
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		return nil, err
	}
	if inserted == 1 {
		detail, err := json.Marshal(map[string]string{"public_key": base64.StdEncoding.EncodeToString(candidate.Public().(ed25519.PublicKey))})
		if err != nil {
			return nil, err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO audit_log(at,actor,action,detail,mutating) VALUES(?,'cli','instance.signing_key_initialized',?,1)`, now(), string(detail)); err != nil {
			return nil, err
		}
	}
	if err = tx.QueryRowContext(ctx, `SELECT sealed_seed FROM instance_signing_key WHERE id=1`).Scan(&sealed); err != nil {
		return nil, err
	}
	key, err := openInstanceSigningKey(box, sealed)
	if err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		clear(key)
		return nil, err
	}
	return key, nil
}

func (s *Store) RotateInstanceSigningKey(ctx context.Context, oldBox, newBox *secret.Box) error {
	if err := s.RequireRotationOwnership(); err != nil {
		return err
	}
	var sealed []byte
	err := s.db.QueryRowContext(ctx, `SELECT sealed_seed FROM instance_signing_key WHERE id=1`).Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	updated, err := secretbox.Reseal(oldBox, newBox, sealed, secret.InstanceSigningKeyAAD())
	if err != nil {
		return errors.New("cannot reseal instance signing key")
	}
	key, err := openInstanceSigningKey(newBox, updated)
	if err != nil {
		return err
	}
	clear(key)
	_, err = s.db.ExecContext(ctx, `UPDATE instance_signing_key SET sealed_seed=? WHERE id=1`, updated)
	return err
}
