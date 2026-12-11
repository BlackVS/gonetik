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

func instanceRecoveryPrepareCmd() *cobra.Command {
	var operation, target, identityFile, kitFile string
	var confirm bool
	var deadline time.Duration
	limits := recoveryexport.DefaultInstanceValidationLimits()
	cmd := &cobra.Command{Use: "prepare", Short: "Prepare an isolated installation from authenticated staging without publishing it", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if !confirm || operation == "" || target == "" || identityFile == "" || kitFile == "" || deadline <= 0 || deadline > time.Hour {
			return errors.New("supply --operation-dir, --target, --identity-file, --kit and --confirm; preparation creates a separate private working copy and resumes only its own interrupted writes, and the deadline must be positive and at most 1h")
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
		result, err := recoveryexport.PrepareInstanceRecovery(ctx, recoveryexport.InstanceRecoveryStageOptions{OperationDirectory: operation, Identity: identity, Signer: signer, Limits: limits}, target)
		if err != nil {
			return err
		}
		return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
	}}
	f := cmd.Flags()
	f.StringVar(&operation, "operation-dir", "", "existing authenticated staging operation; reuse for a retry")
	f.StringVar(&target, "target", "", "absolute future installation root; recorded but not created or published")
	f.StringVar(&identityFile, "identity-file", "", "protected file containing the private X25519 age identity")
	f.StringVar(&kitFile, "kit", "", "independently retained public recovery kit")
	f.BoolVar(&confirm, "confirm", false, "create or resume the private working copy; originals remain unchanged and nothing is activated")
	f.DurationVar(&deadline, "deadline", time.Hour, "cooperative deadline, at most 1h")
	f.Int64Var(&limits.CiphertextBytes, "archive-limit", limits.CiphertextBytes, "maximum ciphertext bytes, may lower the default")
	f.Int64Var(&limits.PayloadBytes, "payload-limit", limits.PayloadBytes, "maximum payload bytes, may lower the default")
	return cmd
}
