package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"os"

	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/deps/gosec2fa/secretbox"
)

// ReconcileRecoveryBeforeRotation runs before the first key rewrite. Exclusive
// state ownership proves that a preparing operation has no surviving writer.
func (s *Store) ReconcileRecoveryBeforeRotation(ctx context.Context, box *secret.Box) error {
	if err := s.RequireRotationOwnership(); err != nil {
		return err
	}
	return s.reconcileRecovery(ctx, box)
}

// Reconcile is called under the instance recovery lock before creating a new
// preparation. A preparing row under this lock has no surviving preparer.
func (r *RecoveryStorage) Reconcile(ctx context.Context) error {
	return r.store.reconcileRecovery(ctx, r.box)
}

func (s *Store) reconcileRecovery(ctx context.Context, box *secret.Box) error {
	ctx, release, err := s.AcquireRecovery(ctx)
	if err != nil {
		return err
	}
	defer release()
	for after := ""; ; {
		rows, err := s.db.QueryContext(ctx, `SELECT id FROM recovery_operations WHERE id>? AND state IN ('preparing','cleaning','deleting') ORDER BY id LIMIT 100`, after)
		if err != nil {
			return ErrRecoveryStorage
		}
		var ids []string
		for rows.Next() {
			var id string
			if rows.Scan(&id) != nil {
				rows.Close()
				return ErrRecoveryStorage
			}
			ids = append(ids, id)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return ErrRecoveryStorage
		}
		if len(ids) == 0 {
			return nil
		}
		r, err := s.OpenRecoveryStorage(box)
		if err != nil {
			return err
		}
		for _, id := range ids {
			op, err := s.RecoveryOperation(ctx, id)
			if err != nil {
				return err
			}
			if op.State == "preparing" {
				if err := s.StartRecoveryCleanup(ctx, id, op.Revision, "failed"); err != nil {
					return err
				}
				op.Revision++
			}
			if err := r.Cleanup(ctx, id, op.Revision); err != nil {
				return err
			}
			after = id
		}
	}
}

// RotateRecoverySecrets includes hidden prepared records. Each update is a
// FULL transaction and keeps its original AAD and preview identity.
func (s *Store) RotateRecoverySecrets(ctx context.Context, oldBox, newBox *secret.Box) error {
	if err := s.RequireRotationOwnership(); err != nil {
		return err
	}
	ctx, release, err := s.AcquireRecovery(ctx)
	if err != nil {
		return err
	}
	defer release()
	type row struct {
		artifact, operation, archive, member, kind string
		sealed                                     []byte
	}
	for after := ""; ; {
		rows, err := s.db.QueryContext(ctx, `SELECT a.id,a.operation_id,o.archive_digest,a.member,s.kind,s.sealed FROM recovery_secrets s JOIN recovery_artifacts a ON a.id=s.artifact_id JOIN recovery_operations o ON o.id=a.operation_id WHERE a.id>? AND o.state IN ('prepared','committed') ORDER BY a.id LIMIT 100`, after)
		if err != nil {
			return ErrRecoveryStorage
		}
		var batch []row
		for rows.Next() {
			var v row
			if rows.Scan(&v.artifact, &v.operation, &v.archive, &v.member, &v.kind, &v.sealed) != nil {
				rows.Close()
				return ErrRecoveryStorage
			}
			batch = append(batch, v)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return ErrRecoveryStorage
		}
		if len(batch) == 0 {
			return nil
		}
		for _, v := range batch {
			aad := secret.RecoveryAAD(v.operation, v.artifact, v.kind, v.archive, v.member)
			sealed, err := secretbox.Reseal(oldBox, newBox, v.sealed, aad)
			if err != nil {
				return ErrRecoveryIntegrity
			}
			if err := s.recoveryTx(ctx, func(tx *sql.Tx) error {
				return recoveryCAS(tx.ExecContext(ctx, `UPDATE recovery_secrets SET sealed=? WHERE artifact_id=? AND kind=? AND sealed=?`, sealed, v.artifact, v.kind, v.sealed))
			}); err != nil {
				return err
			}
			after = v.artifact
		}
	}
}

// VerifyRecoveryAfterRotation authenticates every retained payload under the
// new key before activation, including files of a pending prepared preview.
func (s *Store) VerifyRecoveryAfterRotation(ctx context.Context, box *secret.Box) error {
	if err := s.RequireRotationOwnership(); err != nil {
		return err
	}
	ctx, release, err := s.AcquireRecovery(ctx)
	if err != nil {
		return err
	}
	defer release()
	var storage *RecoveryStorage
	for after := ""; ; {
		rows, err := s.db.QueryContext(ctx, `SELECT a.operation_id,a.metadata FROM recovery_artifacts a JOIN recovery_operations o ON o.id=a.operation_id WHERE a.id>? AND o.state IN ('prepared','committed') ORDER BY a.id LIMIT 100`, after)
		if err != nil {
			return ErrRecoveryStorage
		}
		type item struct {
			id string
			a  RecoveryArtifact
		}
		var batch []item
		for rows.Next() {
			var v item
			var metadata string
			if rows.Scan(&v.id, &metadata) != nil || json.Unmarshal([]byte(metadata), &v.a) != nil {
				rows.Close()
				return ErrRecoveryStorage
			}
			batch = append(batch, v)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return ErrRecoveryStorage
		}
		if len(batch) == 0 {
			return nil
		}
		if storage == nil {
			storage, err = s.OpenRecoveryStorage(box)
			if err != nil {
				return err
			}
		}
		for _, v := range batch {
			if err := storage.verify(ctx, v.a, io.Discard); err != nil {
				return err
			}
			op, err := s.RecoveryOperation(ctx, v.id)
			if err != nil {
				return err
			}
			password, err := storage.password(ctx, v.id, op, v.a)
			clear(password)
			if err != nil {
				return err
			}
			after = v.a.ID
		}
	}
}

// CheckRecoveryRotationFiles refuses unowned payloads before any key rewrite.
// Such files require investigation instead of adoption into the new key set.
func (s *Store) CheckRecoveryRotationFiles(ctx context.Context, box *secret.Box) error {
	if err := s.RequireRotationOwnership(); err != nil {
		return err
	}
	if _, err := os.Lstat(s.RecoveryBlobDir()); os.IsNotExist(err) {
		var count int
		if s.db.QueryRowContext(ctx, `SELECT count(*) FROM recovery_files f JOIN recovery_operations o ON o.id=f.operation_id WHERE o.state IN ('prepared','committed')`).Scan(&count) != nil {
			return ErrRecoveryStorage
		}
		if count != 0 {
			return ErrRecoveryIntegrity
		}
		return nil
	}
	r, err := s.OpenRecoveryStorage(box)
	if err != nil {
		return err
	}
	ids, err := r.blobs.List()
	if err != nil {
		return ErrRecoveryStorage
	}
	for _, id := range ids {
		var count int
		if s.db.QueryRowContext(ctx, `SELECT count(*) FROM recovery_files f JOIN recovery_operations o ON o.id=f.operation_id WHERE f.blob_id=? AND f.state='staged' AND o.state IN ('prepared','committed')`, id).Scan(&count) != nil {
			return ErrRecoveryStorage
		}
		if count != 1 {
			return ErrRecoveryIntegrity
		}
	}
	return nil
}
