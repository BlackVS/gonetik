package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/BlackVS/gonetik/internal/config"
	"github.com/BlackVS/gonetik/internal/recoveryexport"
	"github.com/spf13/cobra"
)

func instanceCaptureCmd(cfgPath *string) *cobra.Command {
	parent := &cobra.Command{Use: "capture", Short: "Inspect stopped whole-service capture inputs"}
	var deadline time.Duration
	check := &cobra.Command{Use: "check", Short: "Check exclusive ownership, schema and signing-key prerequisites", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if deadline <= 0 || deadline > time.Hour {
			return errors.New("capture check deadline must be positive and at most 1h")
		}
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
		defer stop()
		ctx, cancel := context.WithTimeout(ctx, deadline)
		defer cancel()
		cfg, err := config.LoadForBackupAlertStatus(*cfgPath)
		if err != nil {
			return captureConfigError(err)
		}
		result, err := recoveryexport.CheckInstanceCapture(ctx, cfg.DataDir)
		if err != nil {
			return err
		}
		if err = json.NewEncoder(cmd.OutOrStdout()).Encode(result); err != nil {
			return errors.New("cannot write capture prerequisite result")
		}
		return nil
	}}
	check.Flags().DurationVar(&deadline, "deadline", time.Minute, "cooperative check deadline, at most 1h")
	parent.AddCommand(check, instanceCapturePlanCmd(cfgPath), instanceCaptureCreateCmd(cfgPath), instanceCaptureDiscardCmd(), instanceCapturePhaseCmd())
	return parent
}

func captureConfigError(err error) error {
	switch {
	case errors.Is(err, os.ErrNotExist):
		return errors.New("capture configuration file does not exist")
	case errors.Is(err, os.ErrPermission):
		return errors.New("capture configuration file is not readable with current permissions")
	default:
		return errors.New("cannot load capture configuration; check file readability, syntax, setting types and environment overrides")
	}
}

func instanceCapturePlanCmd(cfgPath *string) *cobra.Command {
	limits := recoveryexport.DefaultInstanceInventoryLimits()
	var includes []string
	var deadline time.Duration
	cmd := &cobra.Command{Use: "plan", Short: "Inventory state and explicitly selected deployment files", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if deadline <= 0 || deadline > time.Hour {
			return errors.New("capture plan deadline must be positive and at most 1h")
		}
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
		defer stop()
		ctx, cancel := context.WithTimeout(ctx, deadline)
		defer cancel()
		cfg, err := config.LoadForBackupAlertStatus(*cfgPath)
		if err != nil {
			return captureConfigError(err)
		}
		executable, err := os.Executable()
		if err != nil {
			return errors.New("cannot locate the running producer executable")
		}
		options := recoveryexport.InstancePlanOptions{Config: *cfg, ConfigPath: *cfgPath, Executable: executable, Limits: limits}
		for _, include := range includes {
			name, path, ok := strings.Cut(include, "=")
			if !ok {
				return errors.New("capture dependencies use --include name=path")
			}
			options.Dependencies = append(options.Dependencies, recoveryexport.InstanceDependency{Name: name, Path: path})
		}
		result, err := recoveryexport.PlanInstanceCapture(ctx, options)
		if err != nil {
			return err
		}
		if err = json.NewEncoder(cmd.OutOrStdout()).Encode(result); err != nil {
			return errors.New("cannot write capture inventory result")
		}
		return nil
	}}
	cmd.Flags().DurationVar(&deadline, "deadline", time.Minute, "cooperative inventory deadline, at most 1h")
	cmd.Flags().IntVar(&limits.Entries, "max-entries", limits.Entries, "maximum enumerated entries and database references")
	cmd.Flags().Int64Var(&limits.SourceBytes, "max-source-bytes", limits.SourceBytes, "maximum total source bytes")
	cmd.Flags().Int64Var(&limits.MetadataBytes, "max-metadata-bytes", limits.MetadataBytes, "maximum inventory metadata accounting bytes")
	cmd.Flags().StringArrayVar(&includes, "include", nil, "explicit deployment dependency name=path (repeatable)")
	return cmd
}
