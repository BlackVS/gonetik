package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"

	"github.com/BlackVS/gonetik/internal/recoveryexport"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/spf13/cobra"
)

func instanceRecoveryKitCmd(cfgPath *string) *cobra.Command {
	parent := &cobra.Command{Use: "recovery-kit", Short: "Export and validate public whole-service recovery metadata"}
	var destinationID int64
	export := &cobra.Command{Use: "export", Short: "Export an existing destination and signing public key as JSON", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if destinationID <= 0 {
			return errors.New("supply a positive --destination-id")
		}
		kit, err := readInstanceRecoveryKit(cmd.Context(), *cfgPath, destinationID)
		if err != nil {
			return err
		}
		if json.NewEncoder(cmd.OutOrStdout()).Encode(kit) != nil {
			return errors.New("cannot write public recovery kit")
		}
		return nil
	}}
	export.Flags().Int64Var(&destinationID, "destination-id", 0, "saved S3 destination with a configured public age recipient")
	var kitFile, identityFile string
	validate := &cobra.Command{Use: "validate", Short: "Validate a retained kit locally and optionally check its private age identity", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		kit, err := readInstanceRecoveryKitFile(kitFile)
		if err != nil {
			return err
		}
		if cmd.Flags().Changed("identity-file") {
			identity, err := readRecoveryIdentity(identityFile)
			if err != nil {
				return err
			}
			if err = kit.CheckIdentity(identity); err != nil {
				return err
			}
		}
		result := struct {
			Valid           bool `json:"valid"`
			IdentityChecked bool `json:"identity_checked"`
		}{true, cmd.Flags().Changed("identity-file")}
		if json.NewEncoder(cmd.OutOrStdout()).Encode(result) != nil {
			return errors.New("cannot write recovery kit validation result")
		}
		return nil
	}}
	validate.Flags().StringVar(&kitFile, "kit", "", "independently retained public recovery kit")
	validate.Flags().StringVar(&identityFile, "identity-file", "", "optional protected private X25519 age identity file to match")
	parent.AddCommand(export, validate)
	return parent
}

func readInstanceRecoveryKit(ctx context.Context, configPath string, destinationID int64) (recoveryexport.InstanceRecoveryKit, error) {
	var kit recoveryexport.InstanceRecoveryKit
	err := readRecoveryState(ctx, configPath, func(tx *sql.Tx, box *secret.Box) error {
		settings, err := readRecoverySettings(ctx, tx, box, destinationID)
		if err != nil {
			return err
		}
		var sealed []byte
		if err = tx.QueryRowContext(ctx, "SELECT sealed_seed FROM instance_signing_key WHERE id=1 AND length(sealed_seed)<=4096").Scan(&sealed); err != nil {
			return err
		}
		public, err := sqlite.InstanceSigningPublicKeyFromSealed(box, sealed)
		if err != nil {
			return err
		}
		kit, err = recoveryexport.NewInstanceRecoveryKit(settings.Destination, settings.Recipient, public)
		return err
	})
	if err != nil {
		return recoveryexport.InstanceRecoveryKit{}, errors.New("cannot export recovery kit; check existing state, selected destination, public age recipient and initialized signing identity")
	}
	return kit, nil
}

func readInstanceRecoveryKitFile(path string) (recoveryexport.InstanceRecoveryKit, error) {
	file, err := openInstanceArchiveFile(path)
	if err != nil {
		return recoveryexport.InstanceRecoveryKit{}, errors.New("recovery kit requires a readable regular file")
	}
	raw, readErr := io.ReadAll(io.LimitReader(file, recoveryexport.InstanceKitMaxBytes+1))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil {
		return recoveryexport.InstanceRecoveryKit{}, errors.New("cannot read recovery kit")
	}
	return recoveryexport.ParseInstanceRecoveryKit(raw)
}
