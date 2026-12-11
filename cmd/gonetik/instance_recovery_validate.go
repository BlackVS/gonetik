package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"time"

	"github.com/BlackVS/gonetik/internal/recoveryexport"
	"github.com/spf13/cobra"
)

// Validation, publication and activation each decrypt every retained backup.
// An installation whose blobs predate blob.WriteWorkFactor pays about half a
// second for each, so the hour that suits everything else can be raised here on
// purpose. `instance recovery estimate` says beforehand whether that is needed.
const (
	maxInstallationDeadline   = 24 * time.Hour
	installationDeadlineUsage = "cooperative deadline, at most 24h; a larger value costs nothing unless it is needed, and backups written by earlier versions need about half a second each in this step (`instance recovery estimate` on the running installation counts them)"
)

// installationDeadlineError replaces the failure of whatever was in flight when
// the deadline passed, which otherwise reads like a damaged backup.
func installationDeadlineError(ctx context.Context, deadline time.Duration, err error) error {
	if err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("stopped at its --deadline of %s before finishing; nothing is damaged: repeat the command with a larger --deadline, at most 24h (it starts from its beginning): %w", deadline, err)
	}
	return err
}

func instanceRecoveryValidateCmd() *cobra.Command {
	var operation, identityFile, kitFile string
	var deadline time.Duration
	archiveLimits := recoveryexport.DefaultInstanceValidationLimits()
	limits := recoveryexport.DefaultInstallationValidationLimits()
	cmd := &cobra.Command{Use: "validate", Short: "Validate a prepared installation offline and save its report without activating it", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if operation == "" || identityFile == "" || kitFile == "" || deadline <= 0 || deadline > maxInstallationDeadline {
			return errors.New("supply --operation-dir, --identity-file and --kit; deadline must be positive and at most 24h")
		}
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
		defer stop()
		ctx, cancel := context.WithTimeout(ctx, deadline)
		defer cancel()
		identity, err := readRecoveryIdentity(identityFile)
		if err != nil {
			return err
		}
		kit, err := readInstanceRecoveryKitFile(kitFile)
		if err != nil {
			return err
		}
		if err = kit.CheckIdentity(identity); err != nil {
			return err
		}
		signer, err := kit.PublicSigningKey()
		if err != nil {
			return err
		}
		result, err := recoveryexport.ValidatePreparedInstallation(ctx, recoveryexport.InstanceRecoveryStageOptions{OperationDirectory: operation, Identity: identity, Signer: signer, Limits: archiveLimits}, limits)
		if err != nil {
			return installationDeadlineError(ctx, deadline, err)
		}
		return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
	}}
	f := cmd.Flags()
	f.StringVar(&operation, "operation-dir", "", "existing completed recovery preparation")
	f.StringVar(&identityFile, "identity-file", "", "protected file containing the private X25519 age identity")
	f.StringVar(&kitFile, "kit", "", "independently retained public recovery kit")
	f.DurationVar(&deadline, "deadline", time.Hour, installationDeadlineUsage)
	f.Int64Var(&archiveLimits.CiphertextBytes, "archive-limit", archiveLimits.CiphertextBytes, "maximum ciphertext bytes; may lower the default")
	f.Int64Var(&archiveLimits.PayloadBytes, "payload-limit", archiveLimits.PayloadBytes, "maximum archived payload bytes; may lower the default")
	f.Int64Var(&limits.Records, "record-limit", limits.Records, "maximum records per validation domain; may lower the default")
	f.Int64Var(&limits.MetadataBytes, "metadata-limit", limits.MetadataBytes, "maximum metadata bytes per validation domain; may lower the default")
	f.Int64Var(&limits.DecodedBytes, "decoded-limit", limits.DecodedBytes, "maximum decoded bytes per validation domain; may lower the default")
	return cmd
}
