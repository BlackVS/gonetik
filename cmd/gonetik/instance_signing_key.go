package main

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"

	"github.com/BlackVS/gonetik/internal/recoveryexport"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/spf13/cobra"
)

func instanceSigningKeyCmd(cfgPath *string) *cobra.Command {
	parent := &cobra.Command{Use: "signing-key", Short: "Manage the whole-service backup signing identity"}
	var confirm bool
	run := func(cmd *cobra.Command, _ []string) error {
		initialize := cmd.Name() == "init"
		if initialize && !confirm {
			return errors.New("use --confirm to create and retain the instance signing identity")
		}
		cfg, st, _, err := open(*cfgPath)
		if err != nil {
			return err
		}
		defer st.Close()
		material, err := os.ReadFile(cfg.MasterKeyPath())
		if err != nil {
			return errors.New("cannot read the existing master key for this initialized instance")
		}
		defer clear(material)
		box, err := secret.New(material)
		if err != nil {
			return errors.New("invalid existing master key")
		}
		var key ed25519.PrivateKey
		if initialize {
			key, err = st.InitializeInstanceSigningKey(cmd.Context(), box)
		} else {
			key, err = st.InstanceSigningKey(cmd.Context(), box)
		}
		if err != nil {
			return err
		}
		defer clear(key)
		document, err := recoveryexport.NewInstanceSigningPublicDocument(key.Public().(ed25519.PublicKey))
		if err != nil {
			return err
		}
		return json.NewEncoder(cmd.OutOrStdout()).Encode(document)
	}
	init := &cobra.Command{Use: "init", Short: "Create the signing identity once and display its public key", Args: cobra.NoArgs, RunE: run}
	init.Flags().BoolVar(&confirm, "confirm", false, "Create the signing identity if absent")
	parent.AddCommand(init, &cobra.Command{Use: "show", Short: "Display the existing signing public key", Args: cobra.NoArgs, RunE: run})
	return parent
}
