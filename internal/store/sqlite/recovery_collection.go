package sqlite

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
)

type RecoveryLink struct {
	RecoveryDeviceID string
	DeviceID         int64
	InstanceID       string
	Revision         int64
}

type RecoveryCollection struct {
	Operation RecoveryOperation
	Catalog   RecoveryCatalog
	Links     []RecoveryLink
	Sources   []RecoverySource
}

type RecoveryPreview struct {
	Operation RecoveryOperation
	Catalog   RecoveryCatalog
}

// PreparedPreview is the local administrative inspection boundary. Future web
// callers must require administrator authority. It exposes no payload or secret.
func (r *RecoveryStorage) PreparedPreview(ctx context.Context, id string) (RecoveryPreview, error) {
	ctx, release, err := r.store.AcquireRecovery(ctx)
	if err != nil {
		return RecoveryPreview{}, err
	}
	defer release()
	op, err := r.store.RecoveryOperation(ctx, id)
	if err != nil {
		return RecoveryPreview{}, err
	}
	if op.State != "prepared" {
		return RecoveryPreview{}, ErrRecoveryNotFound
	}
	catalog, err := readRecoveryCatalog(ctx, r.store.db, id)
	if err != nil {
		return RecoveryPreview{}, err
	}
	return RecoveryPreview{Operation: op, Catalog: catalog}, nil
}

func (r *RecoveryStorage) Collection(ctx context.Context, id string) (RecoveryCollection, error) {
	ctx, release, err := r.store.AcquireArtifacts(ctx, false)
	if err != nil {
		return RecoveryCollection{}, err
	}
	defer release()
	op, err := r.store.RecoveryOperation(ctx, id)
	if err != nil {
		return RecoveryCollection{}, err
	}
	if op.State != "committed" {
		return RecoveryCollection{}, ErrRecoveryNotFound
	}
	c, err := readRecoveryCatalog(ctx, r.store.db, id)
	if err != nil {
		return RecoveryCollection{}, err
	}
	rows, err := r.store.db.QueryContext(ctx, `SELECT l.recovery_device_id,coalesce(d.id,0),coalesce(d.instance_id,''),l.revision FROM recovery_associations l JOIN recovery_devices r ON r.id=l.recovery_device_id LEFT JOIN devices d ON d.id=l.device_id AND d.instance_id=l.instance_id WHERE r.operation_id=? ORDER BY r.id`, id)
	if err != nil {
		return RecoveryCollection{}, ErrRecoveryStorage
	}
	var links []RecoveryLink
	for rows.Next() {
		var link RecoveryLink
		if rows.Scan(&link.RecoveryDeviceID, &link.DeviceID, &link.InstanceID, &link.Revision) != nil {
			rows.Close()
			return RecoveryCollection{}, ErrRecoveryStorage
		}
		links = append(links, link)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return RecoveryCollection{}, ErrRecoveryStorage
	}
	rows, err = r.store.db.QueryContext(ctx, `SELECT metadata FROM recovery_sources WHERE operation_id=? ORDER BY source_digest`, id)
	if err != nil {
		return RecoveryCollection{}, ErrRecoveryStorage
	}
	defer rows.Close()
	var sources []RecoverySource
	for rows.Next() {
		var metadata string
		var source RecoverySource
		if rows.Scan(&metadata) != nil || json.Unmarshal([]byte(metadata), &source) != nil || !validateRecoverySource(source) {
			return RecoveryCollection{}, ErrRecoveryIntegrity
		}
		sources = append(sources, source)
	}
	if rows.Err() != nil {
		return RecoveryCollection{}, ErrRecoveryStorage
	}
	return RecoveryCollection{Operation: op, Catalog: c, Links: links, Sources: sources}, nil
}

// Associate changes a current link without rewriting the original import plan.
// The operation revision is the confirmation token for all link changes.
func (r *RecoveryStorage) Associate(ctx context.Context, id string, rev int64, device string, association RecoveryAssociation) error {
	ctx, release, err := r.store.AcquireRecovery(ctx)
	if err != nil {
		return err
	}
	defer release()
	ctx, releaseArtifacts, err := r.store.AcquireArtifacts(ctx, true)
	if err != nil {
		return err
	}
	defer releaseArtifacts()
	return r.store.recoveryTx(ctx, func(tx *sql.Tx) error {
		if _, err := recoveryVersion(ctx, tx, id, rev, "committed"); err != nil {
			return err
		}
		var original string
		err := tx.QueryRowContext(ctx, `SELECT instance_id FROM recovery_devices WHERE id=? AND operation_id=?`, device, id).Scan(&original)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrRecoveryNotFound
		}
		if err != nil {
			return ErrRecoveryStorage
		}
		if association.DeviceID < 0 || (association.DeviceID == 0 && (association.InstanceID != "" || association.MismatchAcknowledged)) || (association.DeviceID > 0 && (!certificateHex(association.InstanceID, 32) || (association.InstanceID != original && !association.MismatchAcknowledged))) {
			return ErrRecoveryConflict
		}
		if err := checkRecoveryAssociations(ctx, tx, []RecoveryDevice{{Association: association}}); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO recovery_associations(recovery_device_id,device_id,instance_id,updated_at) VALUES(?,?,?,?) ON CONFLICT(recovery_device_id) DO UPDATE SET device_id=excluded.device_id,instance_id=excluded.instance_id,revision=recovery_associations.revision+1,updated_at=excluded.updated_at`, device, nullID(association.DeviceID), association.InstanceID, now())
		if err != nil {
			return ErrRecoveryStorage
		}
		return recoveryCAS(tx.ExecContext(ctx, `UPDATE recovery_operations SET revision=revision+1,updated_at=? WHERE id=? AND revision=?`, now(), id, rev))
	})
}

// AddSource records another exact source for an already committed intent.
func (r *RecoveryStorage) AddSource(ctx context.Context, id string, rev int64, source RecoverySource) error {
	if !validateRecoverySource(source) {
		return ErrRecoveryIntegrity
	}
	encoded, err := recoveryJSON(source, 16384)
	if err != nil {
		return err
	}
	// insertRecoverySource hashes the canonical JSON bytes directly.
	digest := sha256.Sum256([]byte(encoded))
	ctx, release, err := r.store.AcquireRecovery(ctx)
	if err != nil {
		return err
	}
	defer release()
	return r.store.recoveryTx(ctx, func(tx *sql.Tx) error {
		if _, err := recoveryVersion(ctx, tx, id, rev, "committed"); err != nil {
			return err
		}
		var count, existing int
		if tx.QueryRowContext(ctx, `SELECT count(*),coalesce(max(source_digest=?),0) FROM recovery_sources WHERE operation_id=?`, hex.EncodeToString(digest[:]), id).Scan(&count, &existing) != nil {
			return ErrRecoveryStorage
		}
		if existing != 0 {
			return nil
		}
		if count >= 100 {
			return ErrRecoveryConflict
		}
		return insertRecoverySource(ctx, tx, id, source)
	})
}
