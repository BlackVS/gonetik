package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/BlackVS/gonetik/internal/secret"
)

func credentialCmd(cfgPath *string) *cobra.Command {
	credential := &cobra.Command{Use: "credential", Short: "Manage SSH credentials"}

	list := &cobra.Command{
		Use:   "list",
		Short: "List credentials (metadata only, never secrets)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, st, _, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			creds, err := st.ListCredentials(cmd.Context())
			if err != nil {
				return err
			}
			for _, c := range creds {
				fmt.Printf("%-4d %-20s user=%-16s %d device(s)  updated %s\n",
					c.ID, c.Name, c.Username, c.Devices, c.UpdatedAt.Local().Format("2006-01-02 15:04"))
			}
			return nil
		},
	}

	var username, password, keyFile, keyPass string
	update := &cobra.Command{
		Use:   "update <name>",
		Short: "Rotate a credential's secret (password or key) and/or change its username",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if username == "" && password == "" && keyFile == "" {
				return fmt.Errorf("nothing to update: pass --username, --password, or --key-file")
			}
			cfg, st, _, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			ctx := cmd.Context()
			id, err := st.CredentialByName(ctx, args[0])
			if err != nil {
				return err
			}
			// Prepare everything fallible (file read, sealing) first, then
			// persist username + secret in one transaction — a bad --key-file
			// must not leave a renamed user paired with the old secret.
			var sealed []byte
			if password != "" || keyFile != "" {
				box, err := secret.LoadOrCreate(cfg.MasterKeyPath())
				if err != nil {
					return err
				}
				sec := map[string]string{}
				if password != "" {
					sec["password"] = password
				}
				if keyFile != "" {
					pem, err := os.ReadFile(keyFile)
					if err != nil {
						return fmt.Errorf("read key file: %w", err)
					}
					sec["key_pem"] = string(pem)
					if keyPass != "" {
						sec["key_pass"] = keyPass
					}
				}
				blob, err := json.Marshal(sec)
				if err != nil {
					return err
				}
				// Same row id -> same AAD as at creation, so a plain cipher
				// overwrite keeps the binding intact.
				if sealed, err = box.Seal(blob, secret.CredentialAAD(id)); err != nil {
					return err
				}
			}
			if err := st.UpdateCredential(ctx, id, username, sealed); err != nil {
				return err
			}
			audit(ctx, st, "credential.update", 0, map[string]any{
				"name": args[0], "username_changed": username != "", "secret_rotated": password != "" || keyFile != "",
			})
			fmt.Printf("credential %s updated\n", args[0])
			return nil
		},
	}
	update.Flags().StringVar(&username, "username", "", "new SSH username")
	update.Flags().StringVar(&password, "password", "", "new SSH password (replaces the whole secret)")
	update.Flags().StringVar(&keyFile, "key-file", "", "new SSH private key file (replaces the whole secret)")
	update.Flags().StringVar(&keyPass, "key-passphrase", "", "passphrase for --key-file")

	var delConfirm bool
	del := &cobra.Command{
		Use:   "delete <name>",
		Short: "Delete a credential (refused while any device references it)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, st, _, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			ctx := cmd.Context()
			id, err := st.CredentialByName(ctx, args[0])
			if err != nil {
				return err
			}
			n, err := st.DevicesUsingCredential(ctx, id)
			if err != nil {
				return err
			}
			if n > 0 {
				return fmt.Errorf("credential %q is used by %d device(s); reassign or remove them first", args[0], n)
			}
			if !delConfirm {
				fmt.Printf("Deleting credential %q permanently discards its encrypted secret. Re-run with --confirm.\n", args[0])
				return nil
			}
			if err := st.DeleteCredential(ctx, id); err != nil {
				return err
			}
			audit(ctx, st, "credential.delete", 0, map[string]any{"name": args[0]})
			fmt.Printf("credential %s deleted\n", args[0])
			return nil
		},
	}
	del.Flags().BoolVar(&delConfirm, "confirm", false, "actually delete the credential")

	credential.AddCommand(list, update, del)
	return credential
}
