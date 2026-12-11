package recoveryexport

import (
	"context"
	"errors"
	"io"
	"os"
	"time"

	"filippo.io/age"
	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/certcapture"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

var ErrPreparation = errors.New("recovery archive preparation failed")
var ErrPreparationCleanup = errors.New("recovery preparation requires cleanup or outcome inspection")

type PreparationOptions struct {
	Limits         ValidationLimits
	EncryptedBytes int64
	Deadline       time.Duration
	AllMembers     bool
	Members        []string
	Associations   map[certcapture.Binding]sqlite.RecoveryAssociation
	Source         sqlite.RecoverySource
	PreviousID     string
}

func DefaultPreparationOptions() PreparationOptions {
	return PreparationOptions{Limits: DefaultValidationLimits(), EncryptedBytes: 9 << 30, Deadline: time.Hour, AllMembers: true, Source: sqlite.RecoverySource{Kind: "local"}}
}

type PreparationResult struct {
	OperationID, PreviewDigest string
	Revision                   int64
	Artifacts, Omitted         int
	EncryptedBytes             int64
}

// PrepareArchive accepts an already-open regular ciphertext file and a parsed
// in-memory identity. It never persists the identity or input path. The caller
// owns both inputs and must keep them stable until return. The operation remains
// hidden until a later explicit Commit with its exact revision and preview.
func PrepareArchive(ctx context.Context, store *sqlite.Store, box *secret.Box, input *os.File, identity *age.X25519Identity, options PreparationOptions) (result PreparationResult, err error) {
	if input == nil {
		return result, ErrPreparation
	}
	return prepareArchive(ctx, store, box, input, identity, options)
}

type preparationFile interface {
	io.ReadSeeker
	Stat() (os.FileInfo, error)
}

func prepareArchive(ctx context.Context, store *sqlite.Store, box *secret.Box, input preparationFile, identity *age.X25519Identity, options PreparationOptions) (result PreparationResult, err error) {
	if store == nil || box == nil || input == nil || identity == nil || options.EncryptedBytes <= 0 || options.EncryptedBytes > 9<<30 || options.Deadline <= 0 || options.Deadline > time.Hour || (options.AllMembers && len(options.Members) != 0) || (!options.AllMembers && len(options.Members) == 0) || len(options.Members) > 4096 || len(options.Associations) > 4096 {
		return result, ErrPreparation
	}
	ctx, cancel := context.WithTimeout(ctx, options.Deadline)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return result, err
	}
	info, e := input.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > options.Limits.CiphertextBytes {
		return result, ErrPreparation
	}
	if _, e = input.Seek(0, io.SeekStart); e != nil {
		return result, ErrPreparation
	}
	selected := map[string]bool{}
	for _, member := range options.Members {
		if selected[member] || (!validPayloadPath(member) && !validCertificatePath(member)) {
			return result, ErrPreparation
		}
		selected[member] = true
	}
	ctx, release, e := store.AcquireRecovery(ctx)
	if e != nil {
		return result, safePreparationError(ctx, e)
	}
	defer release()
	storage, e := store.OpenRecoveryStorage(box)
	if e != nil {
		return result, ErrPreparation
	}
	if e = storage.Reconcile(ctx); e != nil {
		return result, errors.Join(safePreparationError(ctx, e), ErrPreparationCleanup)
	}
	id, e := store.CreateRecoveryOperation(ctx)
	if e != nil {
		return result, safePreparationError(ctx, e)
	}
	result.OperationID = id
	defer func() { err = cleanupFailedPreparation(ctx, store, storage, id, err) }()
	files := map[string]sqlite.RecoveryFile{}
	var written int64
	sink := func(name string, size int64, reader io.Reader) error {
		if !options.AllMembers && !selected[name] {
			_, e := io.Copy(io.Discard, reader)
			return e
		}
		remaining := options.EncryptedBytes - written
		if remaining <= 0 {
			return blob.ErrCiphertextBudget
		}
		file, used, e := storage.StageMeasured(ctx, id, 1, reader, size, remaining)
		written += used
		if e != nil {
			return e
		}
		files[name] = file
		return nil
	}
	var indexes validatedIndexes
	validation, e := validateArchiveWithSink(ctx, input, identity, options.Limits, sink, &indexes)
	defer clear(indexes.passwords)
	defer clear(indexes.secrets)
	if e != nil {
		return result, safePreparationError(ctx, e)
	}
	if len(files) == 0 || (!options.AllMembers && len(files) != len(selected)) {
		return result, ErrPreparation
	}
	catalog, passwords, e := preparedCatalog(indexes, files, options)
	if e != nil {
		return result, ErrPreparation
	}
	defer func() {
		for _, password := range passwords {
			clear(password)
		}
	}()
	catalog.Preparation = &sqlite.RecoveryPreparationContext{
		ArchiveDevices: validation.Devices, OmittedDevices: validation.Devices - len(catalog.Devices),
		CreatedAt: catalog.Preparation.CreatedAt, ProducerVersion: catalog.Preparation.ProducerVersion,
		ArchiveArtifacts: validation.Artifacts, OmittedArtifacts: validation.Artifacts - len(files),
		EncryptedBytes: written, EncryptedBudget: options.EncryptedBytes, DeadlineNanoseconds: int64(options.Deadline),
		CiphertextLimit: options.Limits.CiphertextBytes, PayloadLimit: options.Limits.TotalBytes, IndexLimit: options.Limits.IndexBytes,
		TextLimit: options.Limits.TextBytes, BinaryLimit: options.Limits.BinaryBytes, CertificateLimit: options.Limits.CertificateBytes,
		CertificateTotalLimit: options.Limits.CertificateTotalBytes, MemberLimit: options.Limits.Members,
	}
	preview, e := storage.Prepare(ctx, id, 1, sqlite.RecoveryPreparation{ArchiveDigest: validation.SHA256, ArchiveBytes: validation.CiphertextBytes, PreviousID: options.PreviousID}, catalog, passwords)
	if e != nil {
		return result, safePreparationError(ctx, e)
	}
	return PreparationResult{OperationID: id, PreviewDigest: preview, Revision: 2, Artifacts: len(files), Omitted: validation.Artifacts - len(files), EncryptedBytes: written}, nil
}

// The caller holds recovery ownership and supplies an already-sanitized error.
// A lost acknowledgement can follow a complete prepared transaction, so inspect
// durable state before deciding whether this attempt may be removed.
func cleanupFailedPreparation(ctx context.Context, store *sqlite.Store, storage *sqlite.RecoveryStorage, id string, cause error) error {
	if cause == nil {
		return nil
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	op, err := store.RecoveryOperation(cleanup, id)
	if err != nil || op.State != "preparing" {
		return errors.Join(cause, ErrPreparationCleanup)
	}
	if err = store.StartRecoveryCleanup(cleanup, id, op.Revision, "failed"); err == nil {
		err = storage.Cleanup(cleanup, id, op.Revision+1)
	}
	if err != nil {
		return errors.Join(cause, ErrPreparationCleanup)
	}
	return cause
}

func safePreparationError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, blob.ErrCiphertextBudget) {
		return errors.Join(ErrPreparation, blob.ErrCiphertextBudget)
	}
	var duplicate *sqlite.RecoveryDuplicate
	if errors.As(err, &duplicate) {
		return duplicate
	}
	return ErrPreparation
}
