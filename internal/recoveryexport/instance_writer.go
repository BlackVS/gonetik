package recoveryexport

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"time"

	"filippo.io/age"
	"github.com/BlackVS/gonetik/internal/fsperm"
	"github.com/BlackVS/gonetik/internal/stateaccess"
)

type InstanceArchiveOptions struct {
	StagingDirectory, OutputDirectory string
	Manifest                          []byte
	Signer                            ed25519.PrivateKey
	Recipient                         string
	Limits                            InstanceValidationLimits
	Timeout                           time.Duration
}

// InstanceArchiveReceipt is the durable local publication inventory. It contains
// public identities and ciphertext metadata. Its containing directory is trusted.
type InstanceArchiveReceipt struct {
	Format          string `json:"format"`
	Version         int    `json:"version"`
	SnapshotID      string `json:"snapshot_id"`
	ManifestSHA256  string `json:"manifest_sha256"`
	Signer          string `json:"signer"`
	Recipient       string `json:"recipient"`
	Files           int    `json:"files"`
	PayloadBytes    int64  `json:"payload_bytes"`
	CiphertextBytes int64  `json:"ciphertext_bytes"`
	SHA256          string `json:"sha256"`
}

type InstanceArchiveResult struct {
	Path string `json:"path"`
	InstanceArchiveReceipt
}

type instancePublicationOps struct {
	archive archiveOps
	syncDir func(string) error
	space   func(string, int64) error
}

func defaultInstancePublicationOps() instancePublicationOps {
	return instancePublicationOps{defaultArchiveOps(), syncInstanceDirectory, instanceArchiveSpace}
}

// WriteInstanceArchive consumes an explicitly inventoried, private staging tree.
// Capture and assembly cooperate through its exclusive state lock. The caller
// supplies the persisted instance signer and owns both directories throughout.
// OutputDirectory is a dedicated operation directory outside the staging tree.
// A nonempty result.Path identifies a committed link even when durability fails.
// Retry with the same inputs to reconcile it, keeping the receipt and ciphertext.
func WriteInstanceArchive(ctx context.Context, options InstanceArchiveOptions) (InstanceArchiveResult, error) {
	return writeInstanceArchive(ctx, options, defaultInstancePublicationOps())
}

func writeInstanceArchive(ctx context.Context, o InstanceArchiveOptions, ops instancePublicationOps) (result InstanceArchiveResult, err error) {
	if o.Timeout <= 0 || o.Timeout > time.Hour || !validInstanceLimits(o.Limits) || len(o.Manifest) == 0 || int64(len(o.Manifest)) > o.Limits.ManifestBytes || len(o.Signer) != ed25519.PrivateKeySize {
		return result, errors.New("invalid whole-service assembly options")
	}
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	defer func() {
		if result.Path == "" && ctx.Err() != nil {
			err = errors.Join(err, ctx.Err())
		}
	}()
	raw := bytes.Clone(o.Manifest)
	key := ed25519.PrivateKey(bytes.Clone(o.Signer))
	defer clear(key)
	derived := ed25519.NewKeyFromSeed(key[:ed25519.SeedSize])
	defer clear(derived)
	if !bytes.Equal(key, derived) {
		return result, errors.New("invalid whole-service signing key")
	}
	if _, err = age.ParseX25519Recipient(o.Recipient); err != nil {
		return result, errors.New("an X25519 archive recipient is required")
	}
	m, err := validateInstanceManifest(ctx, raw, o.Limits)
	if err != nil {
		return result, err
	}
	source, output, err := instanceDirectories(o.StagingDirectory, o.OutputDirectory)
	if err != nil {
		return result, err
	}
	if err = checkInstanceOutput(output); err != nil {
		return result, err
	}
	if err = os.Chmod(output, 0700); err != nil {
		return result, err
	}
	if err = fsperm.RestrictToOwner(output); err != nil {
		return result, err
	}
	owner, err := stateaccess.Open(ctx, output, true)
	if err != nil {
		return result, err
	}
	defer owner.Close()
	if err = checkInstanceOutput(output); err != nil {
		return result, err
	}
	if err = ops.syncDir(output); err != nil {
		return result, errors.New("whole-service publication requires directory sync")
	}
	sum := sha256.Sum256(raw)
	expected := InstanceArchiveReceipt{Format: "gonetik-instance-publication", Version: 1, SnapshotID: m.SnapshotID, ManifestSHA256: hex.EncodeToString(sum[:]), Signer: base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)), Recipient: o.Recipient, Files: len(m.Files)}
	for _, file := range m.Files {
		expected.PayloadBytes += file.Size
	}
	if _, statErr := os.Lstat(filepath.Join(output, "receipt.json")); !os.IsNotExist(statErr) {
		return reconcileInstancePublication(ctx, output, expected, o.Limits, ops)
	}
	if _, statErr := os.Lstat(filepath.Join(output, "archive.tar.age")); !os.IsNotExist(statErr) {
		return result, errors.New("published archive has no readable receipt")
	}
	if err = ops.space(output, o.Limits.CiphertextBytes); err != nil {
		return result, err
	}
	if checkPath(source, true) != nil {
		return result, errors.New("staging must be an existing unlinked directory")
	}
	stageOwner, err := stateaccess.Open(ctx, source, true)
	if err != nil {
		return result, err
	}
	defer stageOwner.Close()
	if err = checkInstanceInventory(ctx, source, m); err != nil {
		return result, err
	}
	if err = removeInstancePartials(output); err != nil {
		return result, err
	}
	defer func() {
		if _, statErr := os.Lstat(filepath.Join(output, "receipt.json")); os.IsNotExist(statErr) {
			err = errors.Join(err, removeInstancePartials(output), ops.syncDir(output))
		}
	}()
	candidate := filepath.Join(output, "archive.tar.age.partial")
	writer := archiveWriter{sourceDirs: []string{source}, stageOutput: func(context.Context) (string, int64, error) {
		return filepath.Join(output, "ciphertext.writing"), o.Limits.CiphertextBytes, nil
	}}
	archive, err := writer.publishArchive(ctx, ArchiveOptions{OutputPath: candidate, Recipient: o.Recipient, ProducerVersion: m.Producer.Version, Limits: ArchiveLimits{CiphertextBytes: o.Limits.CiphertextBytes, IndexBytes: o.Limits.ManifestBytes}}, ops.archive, func(ctx context.Context, tw *tar.Writer, _ time.Time) (int, int, error) {
		return 0, len(m.Files), writeInstanceMembers(ctx, tw, source, raw, m, key)
	})
	if err != nil {
		return result, err
	}
	expected.CiphertextBytes, expected.SHA256 = archive.CiphertextBytes, archive.SHA256
	if err = prepareInstanceReceipt(output, expected, ops); err != nil {
		return result, err
	}
	return reconcileInstancePublication(ctx, output, expected, o.Limits, ops)
}
