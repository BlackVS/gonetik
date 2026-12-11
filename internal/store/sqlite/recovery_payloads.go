package sqlite

import (
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"filippo.io/age"
	"hash"
	"io"
	"os"
	"path/filepath"
	"slices"

	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/fsperm"
	"github.com/BlackVS/gonetik/internal/secret"
)

// RecoveryStorage is an internal service. Callers retain the Store's state
// ownership for its lifetime and supply the key loaded under that ownership.
// The future validated preparer is responsible for archive validation before
// Prepare. This service enforces destination ownership and authenticated reads.
type RecoveryStorage struct {
	store *Store
	box   *secret.Box
	blobs *blob.Store
}

// RecoveryBlobDir is where an installation keeps imported recovery payloads.
func RecoveryBlobDir(dataDir string) string { return filepath.Join(dataDir, "recovery", "blobs") }

func (s *Store) RecoveryBlobDir() string { return RecoveryBlobDir(s.dataDir) }

func (s *Store) OpenRecoveryStorage(box *secret.Box) (*RecoveryStorage, error) {
	if box == nil || s.owner == nil || s.dataDir == "" {
		return nil, ErrRecoveryStorage
	}
	root := filepath.Join(s.dataDir, "recovery")
	for _, dir := range []string{root, s.RecoveryBlobDir()} {
		info, err := os.Lstat(dir)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return nil, ErrRecoveryStorage
		}
	}
	if err := blob.PrepareDirectory(root); err != nil {
		return nil, ErrRecoveryStorage
	}
	if err := os.Chmod(root, 0700); err != nil {
		return nil, ErrRecoveryStorage
	}
	if err := fsperm.RestrictToOwner(root); err != nil {
		return nil, ErrRecoveryStorage
	}
	b, err := blob.NewOwned(s.RecoveryBlobDir(), box, s.BlobWork)
	if err != nil {
		return nil, ErrRecoveryStorage
	}
	return &RecoveryStorage{store: s, box: box, blobs: b}, nil
}

// Stage reserves a fresh ID before touching either file path. Any failure
// leaves that reservation owned by the operation for fenced cleanup.
func (r *RecoveryStorage) Stage(ctx context.Context, id string, rev int64, input io.Reader, size int64, digest string) (RecoveryFile, error) {
	if input == nil || size < 0 || size > 256<<20 || !certificateHex(digest, 64) {
		return RecoveryFile{}, ErrRecoveryIntegrity
	}
	f, _, err := r.stage(ctx, id, rev, input, size, digest, 0)
	return f, err
}

// StageMeasured retains provisional encrypted bytes before the trailing archive
// manifest is available. Prepare must later match these measurements to the
// fully validated manifest. The caller retains recovery ownership throughout.
func (r *RecoveryStorage) StageMeasured(ctx context.Context, id string, rev int64, input io.Reader, size, budget int64) (RecoveryFile, int64, error) {
	if input == nil || size < 0 || size > 256<<20 || budget <= 0 {
		return RecoveryFile{}, 0, ErrRecoveryIntegrity
	}
	return r.stage(ctx, id, rev, input, size, "", budget)
}

func (r *RecoveryStorage) stage(ctx context.Context, id string, rev int64, input io.Reader, size int64, digest string, budget int64) (RecoveryFile, int64, error) {
	ctx, release, err := r.store.AcquireRecovery(ctx)
	if err != nil {
		return RecoveryFile{}, 0, err
	}
	defer release()
	file, err := r.store.reserveRecoveryFile(ctx, id, rev, r.unusedFile)
	if err != nil {
		return RecoveryFile{}, 0, err
	}
	h := sha256.New()
	reader := io.TeeReader(io.LimitReader(input, size+1), h)
	var n, written int64
	if budget > 0 {
		n, written, err = r.blobs.WithContext(ctx).PutBounded(file, reader, budget)
	} else {
		n, err = r.blobs.WithContext(ctx).Put(file, reader)
	}
	if err != nil {
		if ctx.Err() != nil {
			return RecoveryFile{}, written, ctx.Err()
		}
		if errors.Is(err, blob.ErrCiphertextBudget) {
			return RecoveryFile{}, written, blob.ErrCiphertextBudget
		}
		return RecoveryFile{}, written, ErrRecoveryStorage
	}
	measured := hex.EncodeToString(h.Sum(nil))
	if n != size || (digest != "" && measured != digest) {
		return RecoveryFile{}, written, ErrRecoveryIntegrity
	}
	if err = r.store.StageRecoveryFile(ctx, id, rev, file, size, measured); err != nil {
		return RecoveryFile{}, written, err
	}
	return RecoveryFile{BlobID: file, State: "staged", Bytes: size, SHA256: measured}, written, nil
}

func (r *RecoveryStorage) unusedFile(id string) bool {
	file := filepath.Join(r.store.RecoveryBlobDir(), id[:2], id+".age")
	info, err := os.Lstat(filepath.Dir(file))
	if err == nil && (!info.IsDir() || info.Mode()&os.ModeSymlink != 0) {
		return false
	}
	if err != nil && !os.IsNotExist(err) {
		return false
	}
	for _, path := range []string{file, file + ".tmp"} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			return false
		}
	}
	return true
}

func recoveryIOError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var pathError *os.PathError
	if errors.As(err, &pathError) {
		return ErrRecoveryStorage
	}
	var mismatch *age.NoIdentityMatchError
	if errors.As(err, &mismatch) {
		return errors.Join(ErrRecoveryIntegrity, ErrRecoveryKey)
	}
	return ErrRecoveryIntegrity
}

// Prepare atomically persists validated metadata, bound secrets and the frozen
// preview. Secrets are indexed by local artifact ID and never serialized.
func (r *RecoveryStorage) Prepare(ctx context.Context, id string, rev int64, p RecoveryPreparation, c RecoveryCatalog, passwords map[string][]byte) (string, error) {
	if err := validateRecoveryCatalog(c); err != nil {
		return "", err
	}
	ctx, release, err := r.store.AcquireRecovery(ctx)
	if err != nil {
		return "", err
	}
	defer release()
	namespace, err := r.store.RecoveryNamespace(ctx)
	if err != nil {
		return "", err
	}
	// Sort copies so callers retain ownership of their input order.
	c.Devices = slices.Clone(c.Devices)
	c.Artifacts = slices.Clone(c.Artifacts)
	slices.SortFunc(c.Devices, func(a, b RecoveryDevice) int { return cmp.Compare(a.ID, b.ID) })
	slices.SortFunc(c.Artifacts, func(a, b RecoveryArtifact) int { return cmp.Compare(a.Member, b.Member) })
	intent := []any{"recovery-intent-v1", p.ArchiveDigest}
	deviceByID := map[string]RecoveryDevice{}
	for _, d := range c.Devices {
		deviceByID[d.ID] = d
	}
	for _, a := range c.Artifacts {
		d := deviceByID[a.DeviceID]
		intent = append(intent, []any{a.Member, d.OriginalID, d.InstanceID, d.Association})
	}
	p.IntentDigest = recoveryDigest(intent)
	p.PreviewDigest = recoveryDigest([]any{"recovery-preview-v1", namespace, id, p.ArchiveDigest, p.ArchiveBytes, c})
	sealed := map[string][]byte{}
	for _, a := range c.Artifacts {
		kind := recoverySecretKind(a.Kind)
		password, ok := passwords[a.ID]
		if kind == "" {
			if ok {
				return "", ErrRecoveryIntegrity
			}
			continue
		}
		if !ok || len(password) > 4096 || (a.Kind == "binary" && len(password) == 0) {
			return "", ErrRecoveryIntegrity
		}
		cipher, err := r.box.Seal(password, secret.RecoveryAAD(id, a.ID, kind, p.ArchiveDigest, a.Member))
		if err != nil {
			return "", ErrRecoveryStorage
		}
		sealed[a.ID] = cipher
	}
	if len(sealed) != len(passwords) {
		return "", ErrRecoveryIntegrity
	}
	err = r.store.prepareRecoveryOperation(ctx, id, rev, p, func(tx *sql.Tx) error {
		var count int
		if tx.QueryRowContext(ctx, `SELECT count(*) FROM recovery_files WHERE operation_id=?`, id).Scan(&count) != nil {
			return ErrRecoveryStorage
		}
		if count != len(c.Artifacts) {
			return ErrRecoveryIntegrity
		}
		if err := checkRecoveryAssociations(ctx, tx, c.Devices); err != nil {
			return err
		}
		return insertRecoveryCatalog(ctx, tx, id, c, sealed)
	})
	if err != nil {
		return "", err
	}
	return p.PreviewDigest, nil
}

func recoveryDigest(v any) string {
	b, _ := json.Marshal(v)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

type recoveryVerifier struct {
	target    io.Writer
	hash      hash.Hash
	remaining int64
}

func (w *recoveryVerifier) Write(p []byte) (int, error) {
	if int64(len(p)) > w.remaining {
		return 0, ErrRecoveryIntegrity
	}
	n, err := w.target.Write(p)
	_, _ = w.hash.Write(p[:n])
	w.remaining -= int64(n)
	return n, err
}
func (r *RecoveryStorage) verify(ctx context.Context, a RecoveryArtifact, target io.Writer) error {
	w := &recoveryVerifier{target: target, hash: sha256.New(), remaining: a.Bytes}
	if err := r.blobs.WithContext(ctx).Get(a.BlobID, w); err != nil {
		return recoveryIOError(ctx, err)
	}
	if w.remaining != 0 || hex.EncodeToString(w.hash.Sum(nil)) != a.SHA256 {
		return ErrRecoveryIntegrity
	}
	return nil
}

func (r *RecoveryStorage) password(ctx context.Context, id string, op RecoveryOperation, a RecoveryArtifact) ([]byte, error) {
	kind := recoverySecretKind(a.Kind)
	if kind == "" {
		return nil, nil
	}
	var sealed []byte
	if r.store.db.QueryRowContext(ctx, `SELECT sealed FROM recovery_secrets WHERE artifact_id=? AND kind=?`, a.ID, kind).Scan(&sealed) != nil {
		return nil, ErrRecoveryStorage
	}
	plain, err := r.box.Open(sealed, secret.RecoveryAAD(id, a.ID, kind, op.ArchiveDigest, a.Member))
	if err != nil {
		return nil, ErrRecoveryIntegrity
	}
	return plain, nil
}

// Commit verifies every payload and secret before the visibility transaction.
// The recovery guard excludes mutation throughout verification; the exclusive
// artifact guard then fences live-device deletion while associations are checked.
func (r *RecoveryStorage) Commit(ctx context.Context, id string, rev int64, preview string) error {
	ctx, release, err := r.store.AcquireRecovery(ctx)
	if err != nil {
		return err
	}
	defer release()
	op, err := r.store.RecoveryOperation(ctx, id)
	if err != nil {
		return err
	}
	if op.State != "prepared" || op.Revision != rev || op.PreviewDigest != preview {
		return ErrRecoveryConflict
	}
	c, err := readRecoveryCatalog(ctx, r.store.db, id)
	if err != nil {
		return err
	}
	for _, a := range c.Artifacts {
		if err := r.verify(ctx, a, io.Discard); err != nil {
			return err
		}
		password, err := r.password(ctx, id, op, a)
		clear(password)
		if err != nil {
			return err
		}
	}
	ctx, releaseArtifacts, err := r.store.AcquireArtifacts(ctx, true)
	if err != nil {
		return err
	}
	defer releaseArtifacts()
	return r.store.recoveryTx(ctx, func(tx *sql.Tx) error {
		current, err := recoveryVersion(ctx, tx, id, rev, "prepared")
		if err != nil {
			return err
		}
		if current.PreviewDigest != preview {
			return ErrRecoveryConflict
		}
		if err := checkRecoveryAssociations(ctx, tx, c.Devices); err != nil {
			return err
		}
		for _, d := range c.Devices {
			if d.Association.DeviceID == 0 {
				continue
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO recovery_associations(recovery_device_id,device_id,instance_id,updated_at) VALUES(?,?,?,?)`, d.ID, d.Association.DeviceID, d.Association.InstanceID, now()); err != nil {
				return ErrRecoveryStorage
			}
		}
		if err := recoveryCAS(tx.ExecContext(ctx, `UPDATE recovery_operations SET state='committed',revision=revision+1,updated_at=? WHERE id=? AND revision=?`, now(), id, rev)); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO audit_log(at,actor,action,detail,mutating) VALUES(?,?,?,?,1)`, now(), "local-recovery", "recovery.commit", `{"operation_id":"`+id+`"}`)
		if err != nil {
			return ErrRecoveryStorage
		}
		return nil
	})
}

// Read streams into a caller-owned unpublished sink. Callers publish the sink
// only after success, since a late authentication failure can follow output.
// The callback consumes the password while shared artifact ownership is held.
func (r *RecoveryStorage) Read(ctx context.Context, id, artifact string, target io.Writer, consumePassword func([]byte) error) error {
	if target == nil {
		return ErrRecoveryIntegrity
	}
	ctx, release, err := r.store.AcquireArtifacts(ctx, false)
	if err != nil {
		return err
	}
	defer release()
	op, err := r.store.RecoveryOperation(ctx, id)
	if err != nil {
		return err
	}
	if op.State != "committed" {
		return ErrRecoveryNotFound
	}
	c, err := readRecoveryCatalog(ctx, r.store.db, id)
	if err != nil {
		return err
	}
	for _, a := range c.Artifacts {
		if a.ID != artifact {
			continue
		}
		password, err := r.password(ctx, id, op, a)
		if err != nil {
			return err
		}
		defer clear(password)
		if err := r.verify(ctx, a, target); err != nil {
			return err
		}
		if consumePassword != nil {
			return consumePassword(password)
		}
		return nil
	}
	return ErrRecoveryNotFound
}

func (r *RecoveryStorage) Cleanup(ctx context.Context, id string, rev int64) error {
	return r.store.CleanRecovery(ctx, id, rev, r.blobs)
}
