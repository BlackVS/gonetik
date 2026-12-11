package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/signal"
	"time"

	"github.com/BlackVS/gonetik/internal/recoveryexport"
	"github.com/spf13/cobra"
)

func instanceArchiveCmd() *cobra.Command {
	parent := &cobra.Command{Use: "archive", Short: "Create and verify whole-service recovery archives locally"}
	limits := recoveryexport.DefaultInstanceValidationLimits()
	var archive, identityFile, signerFile, kitFile string
	var deadline time.Duration
	verify := &cobra.Command{Use: "verify", Short: "Verify a complete encrypted archive against an independently retained signing key", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if archive == "" || identityFile == "" || (signerFile == "" && kitFile == "") || (cmd.Flags().Changed("signer-file") && cmd.Flags().Changed("kit")) || deadline <= 0 || deadline > time.Hour {
			return errors.New("supply --archive, --identity-file, either --signer-file or --kit, and a positive deadline of at most 1h")
		}
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
		defer stop()
		ctx, cancel := context.WithTimeout(ctx, deadline)
		defer cancel()
		identity, err := readRecoveryIdentity(identityFile)
		if err != nil {
			return err
		}
		var signer ed25519.PublicKey
		if kitFile != "" {
			var kit recoveryexport.InstanceRecoveryKit
			kit, err = readInstanceRecoveryKitFile(kitFile)
			if err != nil {
				return err
			}
			if err = kit.CheckIdentity(identity); err != nil {
				return err
			}
			signer, err = kit.PublicSigningKey()
		} else {
			signer, err = readInstanceSigningPublicFile(signerFile)
		}
		if err != nil {
			return err
		}
		input, err := openInstanceArchiveFile(archive)
		if err != nil {
			return err
		}
		defer input.Close()
		result, err := recoveryexport.ValidateInstanceArchive(ctx, input, identity, signer, limits)
		if err != nil {
			return err
		}
		if err = json.NewEncoder(cmd.OutOrStdout()).Encode(result); err != nil {
			return errors.New("cannot write archive verification result")
		}
		return nil
	}}
	f := verify.Flags()
	f.StringVar(&archive, "archive", "", "local encrypted whole-service archive")
	f.StringVar(&identityFile, "identity-file", "", "protected file containing one private X25519 age identity")
	f.StringVar(&signerFile, "signer-file", "", "independently retained JSON from instance signing-key show")
	f.StringVar(&kitFile, "kit", "", "independently retained recovery kit containing the signing key and age recipient")
	f.DurationVar(&deadline, "deadline", time.Hour, "cooperative verification deadline, at most 1h")
	f.Int64Var(&limits.CiphertextBytes, "archive-limit", limits.CiphertextBytes, "maximum ciphertext bytes, may lower the default")
	f.Int64Var(&limits.PayloadBytes, "payload-limit", limits.PayloadBytes, "maximum total payload bytes, may lower the default")
	parent.AddCommand(verify)
	return parent
}

func readInstanceSigningPublicFile(path string) (ed25519.PublicKey, error) {
	public, err := openInstanceArchiveFile(path)
	if err != nil {
		return nil, err
	}
	raw, readErr := io.ReadAll(io.LimitReader(public, 4097))
	closeErr := public.Close()
	if readErr != nil || closeErr != nil {
		return nil, errors.New("cannot read signing public-key document")
	}
	return recoveryexport.ParseInstanceSigningPublicKey(raw)
}

func openInstanceArchiveFile(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("archive verification requires readable regular input files")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot open archive verification input")
	}
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		file.Close()
		return nil, errors.New("archive verification input changed while opening")
	}
	return file, nil
}
