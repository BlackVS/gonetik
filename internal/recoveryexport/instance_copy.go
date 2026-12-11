package recoveryexport

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/BlackVS/gonetik/internal/fsperm"
	"github.com/BlackVS/gonetik/internal/stateaccess"
)

// InstanceCopyPublication is a checked local publication. Its paths are valid
// only while the callback passed to WithInstanceCopyPublication is running.
type InstanceCopyPublication struct {
	Archive, Journal, SHA256 string
}

// WithInstanceCopyPublication validates the local receipt and recovery kit,
// then holds exclusive publication ownership until use returns. It performs no
// network operations; the caller supplies the optional transfer implementation.
func WithInstanceCopyPublication(ctx context.Context, publicationDirectory, journalPath string, kit InstanceRecoveryKit, use func(InstanceCopyPublication) error) error {
	if kit.validate() != nil || publicationDirectory == "" || journalPath == "" || use == nil {
		return errors.New("a valid recovery kit, publication directory, copy journal and consumer are required")
	}

	directory, err := filepath.Abs(publicationDirectory)
	if err != nil || checkPath(directory, true) != nil {
		return errors.New("publication directory is missing or linked")
	}
	journal, err := filepath.Abs(journalPath)
	if err != nil || checkPath(filepath.Dir(journal), true) != nil {
		return errors.New("invalid transfer journal path")
	}
	publicationInfo, publicationErr := os.Stat(directory)
	journalParentInfo, journalParentErr := os.Stat(filepath.Dir(journal))
	if publicationErr != nil || journalParentErr != nil || os.SameFile(publicationInfo, journalParentInfo) {
		return errors.New("transfer journal must have a separate existing parent")
	}
	relative, err := filepath.Rel(directory, journal)
	if err != nil || relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return errors.New("transfer journal must be outside the publication directory")
	}
	lock := filepath.Join(directory, ".gonetik-state.lock")
	if _, err = os.Lstat(lock); !os.IsNotExist(err) && checkPath(lock, false) != nil {
		return errors.New("invalid publication coordination file")
	}
	owner, err := stateaccess.Open(ctx, directory, true)
	if err != nil {
		return err
	}
	defer owner.Close()
	if err = checkInstanceOutput(directory); err != nil {
		return err
	}
	receipt, err := readInstanceCopyReceipt(directory, kit)
	if err != nil {
		return err
	}
	archive := filepath.Join(directory, "archive.tar.age")
	if checkPath(archive, false) != nil {
		return errors.New("completed instance archive is missing or linked")
	}
	info, err := os.Stat(archive)
	if err != nil || info.Size() != receipt.CiphertextBytes {
		return errors.New("instance archive size differs from its publication receipt")
	}
	return use(InstanceCopyPublication{Archive: archive, Journal: journal, SHA256: receipt.SHA256})
}

func readInstanceCopyReceipt(directory string, kit InstanceRecoveryKit) (InstanceArchiveReceipt, error) {
	var receipt InstanceArchiveReceipt
	path := filepath.Join(directory, "receipt.json")
	if checkPath(path, false) != nil {
		return receipt, errors.New("instance publication receipt is unavailable")
	}
	file, err := os.Open(path)
	if err != nil {
		return receipt, err
	}
	defer file.Close()
	if fsperm.CheckPrivateFile(file) != nil {
		return receipt, errors.New("instance publication receipt must be private")
	}
	raw, err := io.ReadAll(io.LimitReader(file, 4097))
	limits := DefaultInstanceValidationLimits()
	if err != nil || len(raw) > 4096 || !decodeCertificateJSON(raw, &receipt) || receipt.Format != "gonetik-instance-publication" || receipt.Version != 1 || !instanceHex(receipt.SnapshotID, 32) || !instanceHex(receipt.ManifestSHA256, 64) || !instanceHex(receipt.SHA256, 64) || receipt.Files < 4 || receipt.Files > limits.Files || receipt.PayloadBytes <= 0 || receipt.PayloadBytes > limits.PayloadBytes || receipt.CiphertextBytes <= 0 || receipt.CiphertextBytes > limits.CiphertextBytes {
		return receipt, errors.New("invalid whole-service publication receipt")
	}
	if receipt.Recipient != kit.Recipient || receipt.Signer != kit.SigningKey.PublicKey {
		return receipt, errors.New("publication recipient or signer differs from the recovery kit")
	}
	return receipt, nil
}
