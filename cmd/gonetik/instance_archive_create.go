package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/signal"
	"time"

	"github.com/BlackVS/gonetik/internal/recoveryexport"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/spf13/cobra"
)

func instanceArchiveCreateCmd(cfgPath *string) *cobra.Command {
	o := recoveryexport.InstanceArchiveOptions{Limits: recoveryexport.DefaultInstanceValidationLimits()}
	var manifest string
	var confirm bool
	cmd := &cobra.Command{Use: "create-staged", Short: "Sign and encrypt an explicitly inventoried frozen staging tree", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if !confirm || manifest == "" || o.StagingDirectory == "" || o.OutputDirectory == "" || o.Recipient == "" || o.Timeout <= 0 || o.Timeout > time.Hour || o.Limits.ManifestBytes <= 0 || o.Limits.ManifestBytes > 32<<20 {
			return errors.New("supply --staging-dir, --manifest, --output-dir, --recipient and --confirm with bounded limits")
		}
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
		defer stop()
		ctx, cancel := context.WithTimeout(ctx, o.Timeout)
		defer cancel()
		file, err := openInstanceArchiveFile(manifest)
		if err != nil {
			return err
		}
		raw, readErr := io.ReadAll(io.LimitReader(file, o.Limits.ManifestBytes+1))
		closeErr := file.Close()
		if readErr != nil || closeErr != nil || int64(len(raw)) > o.Limits.ManifestBytes {
			return errors.New("cannot read bounded staging manifest")
		}
		cfg, st, _, err := open(*cfgPath)
		if err != nil {
			return err
		}
		defer st.Close()
		material, err := os.ReadFile(cfg.MasterKeyPath())
		if err != nil {
			return errors.New("cannot read the initialized instance master key")
		}
		defer clear(material)
		box, err := secret.New(material)
		if err != nil {
			return errors.New("invalid initialized instance master key")
		}
		key, err := st.InstanceSigningKey(ctx, box)
		if err != nil {
			return err
		}
		defer clear(key)
		o.Manifest, o.Signer = raw, key
		result, err := recoveryexport.WriteInstanceArchive(ctx, o)
		if err != nil {
			return err
		}
		return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
	}}
	f := cmd.Flags()
	f.StringVar(&o.StagingDirectory, "staging-dir", "", "owned frozen directory containing the logical payload tree")
	f.StringVar(&manifest, "manifest", "", "explicit v1 inventory JSON outside the payload tree")
	f.StringVar(&o.OutputDirectory, "output-dir", "", "dedicated private operation directory for ciphertext and receipt")
	f.StringVar(&o.Recipient, "recipient", "", "public X25519 age recovery recipient")
	f.BoolVar(&confirm, "confirm", false, "Create or reconcile this staged instance archive")
	f.DurationVar(&o.Timeout, "deadline", time.Hour, "cooperative assembly deadline, at most 1h")
	f.Int64Var(&o.Limits.CiphertextBytes, "archive-limit", o.Limits.CiphertextBytes, "maximum ciphertext bytes, may lower the default")
	f.Int64Var(&o.Limits.PayloadBytes, "payload-limit", o.Limits.PayloadBytes, "maximum total payload bytes, may lower the default")
	f.Int64Var(&o.Limits.ManifestBytes, "manifest-limit", o.Limits.ManifestBytes, "maximum manifest bytes, may lower the default")
	return cmd
}
