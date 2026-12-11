package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"time"

	"github.com/BlackVS/gonetik/internal/config"
	"github.com/BlackVS/gonetik/internal/recoveryexport"
	"github.com/spf13/cobra"
)

func captureProducerCommit() string {
	if len(commit) == 40 {
		return commit
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	var revision string
	modified := false
	for _, setting := range info.Settings {
		if setting.Key == "vcs.revision" {
			revision = setting.Value
		}
		if setting.Key == "vcs.modified" && setting.Value == "true" {
			modified = true
		}
	}
	if modified || len(revision) != 40 {
		return ""
	}
	if commit != "unknown" && !strings.HasPrefix(revision, commit) {
		return ""
	}
	return revision
}

func instanceCaptureCreateCmd(cfgPath *string) *cobra.Command {
	o := recoveryexport.InstanceCaptureOptions{Limits: recoveryexport.DefaultInstanceValidationLimits(), Plan: recoveryexport.InstancePlanOptions{Limits: recoveryexport.DefaultInstanceInventoryLimits()}, ProducerVersion: version, ProducerCommit: captureProducerCommit()}
	var includes []string
	var confirm bool
	cmd := &cobra.Command{Use: "create", Short: "Capture stopped state and publish a signed encrypted whole-service archive", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if !confirm || o.OperationDirectory == "" || o.Recipient == "" {
			return errors.New("supply --operation-dir, --recipient and --confirm to create or resume this private capture")
		}
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
		defer stop()
		if _, err := os.Lstat(filepath.Join(o.OperationDirectory, "operation.json")); os.IsNotExist(err) {
			cfg, err := config.LoadForBackupAlertStatus(*cfgPath)
			if err != nil {
				return captureConfigError(err)
			}
			executable, err := os.Executable()
			if err != nil {
				return errors.New("cannot locate producer executable")
			}
			o.Plan.Config, o.Plan.ConfigPath, o.Plan.Executable = *cfg, *cfgPath, executable
			for _, include := range includes {
				name, path, ok := strings.Cut(include, "=")
				if !ok {
					return errors.New("capture dependencies use --include name=path")
				}
				o.Plan.Dependencies = append(o.Plan.Dependencies, recoveryexport.InstanceDependency{Name: name, Path: path})
			}
		}
		result, err := recoveryexport.CaptureInstanceArchive(ctx, o)
		if err != nil {
			return err
		}
		if o.StageOnly {
			return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]string{"state": "staged", "snapshot_id": result.SnapshotID})
		}
		return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
	}}
	f := cmd.Flags()
	f.StringVar(&o.OperationDirectory, "operation-dir", "", "new private directory for the operation record, manifest and plaintext staging")
	f.StringVar(&o.OutputDirectory, "output-dir", "", "dedicated publication directory (default operation-dir/publication)")
	f.StringVar(&o.Recipient, "recipient", "", "public X25519 recovery recipient; private identity is held separately")
	f.StringVar(&o.ProducerCommit, "producer-commit", o.ProducerCommit, "full revision of this executable when clean build metadata is unavailable")
	f.StringArrayVar(&includes, "include", nil, "explicit deployment dependency name=path (repeatable)")
	f.BoolVar(&confirm, "confirm", false, "Create or resume private plaintext staging and an encrypted archive using these inputs")
	f.BoolVar(&o.StageOnly, "stage-only", false, "stop once the frozen payload set is durable and the source is released; repeat without this flag to encrypt")
	f.DurationVar(&o.CaptureTimeout, "capture-deadline", 5*time.Minute, "cooperative source ownership/copy deadline, at most 1h")
	f.DurationVar(&o.AssemblyTimeout, "assembly-deadline", time.Hour, "cooperative encryption/publication deadline, at most 1h")
	f.Int64Var(&o.Limits.PayloadBytes, "payload-limit", o.Limits.PayloadBytes, "maximum staged payload bytes, may lower the default")
	f.Int64Var(&o.Limits.CiphertextBytes, "archive-limit", o.Limits.CiphertextBytes, "maximum encrypted archive bytes, may lower the default")
	f.Int64Var(&o.Limits.ManifestBytes, "manifest-limit", o.Limits.ManifestBytes, "maximum manifest bytes, may lower the default")
	return cmd
}

func instanceCaptureDiscardCmd() *cobra.Command {
	var directory string
	var confirm bool
	var deadline time.Duration
	cmd := &cobra.Command{Use: "discard-staging", Short: "Remove verified plaintext staging while retaining archive and operation evidence", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if !confirm || directory == "" || deadline <= 0 || deadline > time.Hour {
			return errors.New("supply --operation-dir and --confirm with a positive deadline up to 1h to discard plaintext staging")
		}
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
		defer stop()
		ctx, cancel := context.WithTimeout(ctx, deadline)
		defer cancel()
		if err := recoveryexport.DiscardInstanceCaptureStaging(ctx, directory); err != nil {
			return err
		}
		return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]string{"state": "staging_discarded"})
	}}
	cmd.Flags().StringVar(&directory, "operation-dir", "", "capture operation containing a complete frozen inventory")
	cmd.Flags().BoolVar(&confirm, "confirm", false, "Delete this operation's verified plaintext payloads and preserve any existing ciphertext, manifest and record")
	cmd.Flags().DurationVar(&deadline, "deadline", 5*time.Minute, "cooperative cleanup deadline, at most 1h")
	return cmd
}
