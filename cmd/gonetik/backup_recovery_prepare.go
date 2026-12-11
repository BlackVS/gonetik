package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/signal"

	"github.com/BlackVS/gonetik/internal/certcapture"
	"github.com/BlackVS/gonetik/internal/recoveryexport"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/spf13/cobra"
)

type recoveryAssociationInput struct {
	OriginalID int64
	InstanceID string
	Target     sqlite.RecoveryAssociation
}

func readRecoveryAssociations(path string) (map[certcapture.Binding]sqlite.RecoveryAssociation, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot read association plan")
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if err != nil || len(raw) > 1<<20 {
		return nil, errors.New("association plan exceeds 1 MiB")
	}
	var entries []recoveryAssociationInput
	if json.Unmarshal(raw, &entries) != nil || len(entries) > 4096 {
		return nil, errors.New("invalid association plan")
	}
	result := map[certcapture.Binding]sqlite.RecoveryAssociation{}
	for _, entry := range entries {
		binding := certcapture.Binding{DeviceID: entry.OriginalID, InstanceID: entry.InstanceID}
		if _, exists := result[binding]; exists {
			return nil, errors.New("duplicate association binding")
		}
		result[binding] = entry.Target
	}
	return result, nil
}

func recoveryPrepareCmd(cfgPath *string) *cobra.Command {
	options := recoveryexport.DefaultPreparationOptions()
	var archive, identityFile, associationFile string
	cmd := &cobra.Command{Use: "prepare", Short: "Authenticate an archive and stage an encrypted preview for explicit commit", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
		defer stop()
		if archive == "" || identityFile == "" {
			return errors.New("supply --archive and --identity-file")
		}
		identity, err := readRecoveryIdentity(identityFile)
		if err != nil {
			return err
		}
		options.Associations, err = readRecoveryAssociations(associationFile)
		if err != nil {
			return err
		}
		options.AllMembers = len(options.Members) == 0
		if options.Source.Endpoint != "" || options.Source.Region != "" || options.Source.Bucket != "" || options.Source.Key != "" || options.Source.Version != "" {
			if options.Source.Endpoint == "" || options.Source.Region == "" || options.Source.Bucket == "" || options.Source.Key == "" || options.Source.Version == "" {
				return errors.New("supply all five source fields for asserted S3 provenance")
			}
			options.Source.Kind = "s3-asserted"
		}
		input, err := os.Open(archive)
		if err != nil {
			return errors.New("cannot open encrypted archive")
		}
		defer input.Close()
		st, box, storage, err := openRecovery(ctx, *cfgPath, true)
		if err != nil {
			return err
		}
		defer st.Close()
		result, err := recoveryexport.PrepareArchive(ctx, st, box, input, identity, options)
		var duplicate *sqlite.RecoveryDuplicate
		if errors.As(err, &duplicate) {
			if duplicate.State == "committed" {
				op, readErr := st.RecoveryOperation(ctx, duplicate.OperationID)
				if readErr != nil {
					return readErr
				}
				if sourceErr := storage.AddSource(ctx, duplicate.OperationID, op.Revision, options.Source); sourceErr != nil {
					return sourceErr
				}
			}
			if writeErr := recoveryStatus(cmd, st, storage, duplicate.OperationID); writeErr != nil {
				return writeErr
			}
			return err
		}
		if err != nil {
			if result.OperationID != "" {
				_ = recoveryJSON(cmd, result)
			}
			return err
		}
		return recoveryStatus(cmd, st, storage, result.OperationID)
	}}
	f := cmd.Flags()
	f.StringVar(&archive, "archive", "", "local encrypted portable archive")
	f.StringVar(&identityFile, "identity-file", "", "protected file containing one private X25519 age identity")
	f.StringVar(&associationFile, "associations", "", "optional bounded JSON plan binding original device identities to live targets")
	f.StringArrayVar(&options.Members, "member", nil, "exact artifact member to select, repeatable; default selects all")
	f.StringVar(&options.PreviousID, "previous-operation", "", "explicit terminal predecessor for a new import generation")
	f.Int64Var(&options.EncryptedBytes, "encrypted-budget", options.EncryptedBytes, "maximum destination ciphertext bytes, including overhead")
	f.DurationVar(&options.Deadline, "deadline", options.Deadline, "cooperative preparation deadline, at most 1h")
	f.Int64Var(&options.Limits.CiphertextBytes, "archive-limit", options.Limits.CiphertextBytes, "maximum input ciphertext bytes")
	f.Int64Var(&options.Limits.TotalBytes, "payload-limit", options.Limits.TotalBytes, "maximum total plaintext payload bytes")
	f.StringVar(&options.Source.Endpoint, "source-endpoint", "", "asserted HTTPS S3 endpoint")
	f.StringVar(&options.Source.Region, "source-region", "", "asserted signing region")
	f.StringVar(&options.Source.Bucket, "source-bucket", "", "asserted source bucket")
	f.StringVar(&options.Source.Key, "source-key", "", "exact asserted object key")
	f.StringVar(&options.Source.Version, "source-version", "", "exact asserted immutable version ID")
	return cmd
}
