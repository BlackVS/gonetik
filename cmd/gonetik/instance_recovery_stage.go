package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/signal"
	"time"

	"github.com/BlackVS/gonetik/internal/recoveryexport"
	"github.com/spf13/cobra"
)

func instanceRecoveryStageCmd() *cobra.Command {
	var operation, archive, identityFile, kitFile string
	var confirm bool
	var deadline time.Duration
	limits := recoveryexport.DefaultInstanceValidationLimits()
	cmd := &cobra.Command{Use: "stage", Short: "Verify and stage a whole-service archive privately without activating it", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if !confirm || operation == "" || identityFile == "" || kitFile == "" || deadline <= 0 || deadline > time.Hour {
			return errors.New("supply --operation-dir, --identity-file, --kit and --confirm; staging retains private plaintext and ciphertext, and the deadline must be positive and at most 1h")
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
		result, err := recoveryexport.StageInstanceRecovery(ctx, recoveryexport.InstanceRecoveryStageOptions{OperationDirectory: operation, Archive: archive, Identity: identity, Signer: signer, Limits: limits})
		if err != nil {
			return err
		}
		return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
	}}
	f := cmd.Flags()
	f.StringVar(&operation, "operation-dir", "", "new private recovery operation directory; reuse for a retry")
	f.StringVar(&archive, "archive", "", "private encrypted archive for a new operation; omit on retries")
	f.StringVar(&identityFile, "identity-file", "", "protected file containing the private X25519 age identity")
	f.StringVar(&kitFile, "kit", "", "independently retained public recovery kit")
	f.BoolVar(&confirm, "confirm", false, "retain a private plaintext staging tree; this does not activate or publish an installation")
	f.DurationVar(&deadline, "deadline", time.Hour, "cooperative deadline, at most 1h")
	f.Int64Var(&limits.CiphertextBytes, "archive-limit", limits.CiphertextBytes, "maximum ciphertext bytes, may lower the default")
	f.Int64Var(&limits.PayloadBytes, "payload-limit", limits.PayloadBytes, "maximum payload bytes, may lower the default")
	return cmd
}

func instanceRecoveryDiscardCmd() *cobra.Command {
	var operation string
	var confirm bool
	var deadline time.Duration
	cmd := &cobra.Command{Use: "discard-staging", Short: "Remove owned recovery plaintext while retaining the encrypted archive and gates", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if !confirm || operation == "" || deadline <= 0 || deadline > time.Hour {
			return errors.New("supply --operation-dir and --confirm to delete staged plaintext; encrypted archive and recovery metadata remain; deadline must be positive and at most 1h")
		}
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
		defer stop()
		ctx, cancel := context.WithTimeout(ctx, deadline)
		defer cancel()
		if err := recoveryexport.DiscardInstanceRecoveryStaging(ctx, operation); err != nil {
			return err
		}
		return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]string{"phase": "discarded"})
	}}
	cmd.Flags().StringVar(&operation, "operation-dir", "", "existing recovery staging operation")
	cmd.Flags().BoolVar(&confirm, "confirm", false, "delete inventoried plaintext; retain ciphertext, metadata and recovery gates")
	cmd.Flags().DurationVar(&deadline, "deadline", time.Hour, "cooperative cleanup deadline, at most 1h")
	return cmd
}
