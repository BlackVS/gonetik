package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/BlackVS/gonetik/internal/fsperm"
	"github.com/BlackVS/gonetik/internal/recoveryexport"
	"github.com/spf13/cobra"
)

func instanceRecoveryInstallCmd(activate bool) *cobra.Command {
	name, description := "publish", "Publish a freshly validated private installation without replacing an existing destination"
	if activate {
		name, description = "activate", "Explicitly allow recovered state access while automatic work remains held"
	}
	var operation, identityFile, kitFile, user, passwordFile string
	var confirm, fenced bool
	var deadline time.Duration
	archiveLimits := recoveryexport.DefaultInstanceValidationLimits()
	limits := recoveryexport.DefaultInstallationValidationLimits()
	cmd := &cobra.Command{Use: name, Short: description, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if !confirm || operation == "" || identityFile == "" || kitFile == "" || deadline <= 0 || deadline > maxInstallationDeadline {
			return errors.New("supply --operation-dir, --identity-file, --kit and --confirm; this changes the recorded installation target; deadline must be positive and at most 24h")
		}
		if activate && !fenced {
			return errors.New("activation requires --source-fenced: confirm the original instance cannot run and the recovered host identity and management access have been reviewed")
		}
		if (user == "") != (passwordFile == "") {
			return errors.New("supply --bootstrap-user and --password-file together, or omit both to use existing administrators")
		}
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
		defer stop()
		ctx, cancel := context.WithTimeout(ctx, deadline)
		defer cancel()
		identity, e := readRecoveryIdentity(identityFile)
		if e != nil {
			return e
		}
		kit, e := readInstanceRecoveryKitFile(kitFile)
		if e != nil {
			return e
		}
		if e = kit.CheckIdentity(identity); e != nil {
			return e
		}
		signer, e := kit.PublicSigningKey()
		if e != nil {
			return e
		}
		options := recoveryexport.InstanceRecoveryStageOptions{OperationDirectory: operation, Identity: identity, Signer: signer, Limits: archiveLimits}
		var result recoveryexport.InstanceInstallationResult
		if activate {
			var password []byte
			if passwordFile != "" {
				password, e = readBootstrapPassword(passwordFile)
				if e != nil {
					return e
				}
				defer clear(password)
			}
			result, e = recoveryexport.ActivateInstanceRecovery(ctx, options, limits, recoveryexport.InstanceActivationOptions{BootstrapUser: user, BootstrapPassword: password})
		} else {
			result, e = recoveryexport.PublishInstanceRecovery(ctx, options, limits)
		}
		if e != nil {
			return installationDeadlineError(ctx, deadline, e)
		}
		return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
	}}
	f := cmd.Flags()
	f.StringVar(&operation, "operation-dir", "", "existing prepared recovery operation; its recorded target is used")
	f.StringVar(&identityFile, "identity-file", "", "protected file containing the private age identity")
	f.StringVar(&kitFile, "kit", "", "independently retained public recovery kit")
	f.BoolVar(&confirm, "confirm", false, description+"; retained original evidence is not deleted")
	f.DurationVar(&deadline, "deadline", time.Hour, installationDeadlineUsage)
	f.Int64Var(&archiveLimits.CiphertextBytes, "archive-limit", archiveLimits.CiphertextBytes, "maximum ciphertext bytes; may lower the default")
	f.Int64Var(&archiveLimits.PayloadBytes, "payload-limit", archiveLimits.PayloadBytes, "maximum archived payload bytes; may lower the default")
	f.Int64Var(&limits.Records, "record-limit", limits.Records, "maximum records per validation domain; may lower the default")
	f.Int64Var(&limits.MetadataBytes, "metadata-limit", limits.MetadataBytes, "maximum metadata bytes per domain; may lower the default")
	f.Int64Var(&limits.DecodedBytes, "decoded-limit", limits.DecodedBytes, "maximum decoded bytes per domain; may lower the default")
	if activate {
		f.BoolVar(&fenced, "source-fenced", false, "assert original instance is fenced and recovered origin, TLS and management access were reviewed")
		f.StringVar(&user, "bootstrap-user", "", "optional new unique local administrator; existing accounts are preserved")
		f.StringVar(&passwordFile, "password-file", "", "private file containing the new administrator password, never a command-line password")
	}
	return cmd
}

func readBootstrapPassword(path string) ([]byte, error) {
	info, e := os.Lstat(path)
	if e != nil || !info.Mode().IsRegular() {
		return nil, errors.New("bootstrap password must be a private regular file")
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, errors.New("cannot open bootstrap password file")
	}
	defer f.Close()
	actual, e := f.Stat()
	if e != nil || !os.SameFile(info, actual) || fsperm.CheckPrivateFile(f) != nil {
		return nil, errors.New("bootstrap password file is not private")
	}
	raw, e := io.ReadAll(io.LimitReader(f, 1027))
	if e != nil {
		return nil, errors.New("cannot read bootstrap password")
	}
	defer clear(raw)
	password := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
	if len(password) < 12 || len(password) > 1024 || strings.ContainsAny(password, "\r\n\x00") {
		return nil, errors.New("bootstrap password must be one line of 12 to 1024 bytes")
	}
	return []byte(password), nil
}
