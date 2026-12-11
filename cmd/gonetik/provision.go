package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/BlackVS/gonetik/internal/fleet"
	"github.com/BlackVS/gonetik/internal/secret"
)

// deviceProvisionCmd writes the router-side half of onboarding: gonetik needs
// SSH access to configure SSH access, so this one step cannot be automated
// away — but it can stop being hand-typed. The device's own public key is
// embedded, so there is nothing to look up, match or transcribe.
func deviceProvisionCmd(cfgPath *string) *cobra.Command {
	var out, from, username, comment, password, profile string
	var harden bool
	cmd := &cobra.Command{
		Use:   "provision-script <device>",
		Short: "Print the RouterOS commands that let gonetik into a device",
		Long: "Render the commands a router needs before gonetik can reach it: create the\n" +
			"user, install gonetik's public key (embedded in the script — nothing to\n" +
			"upload), and optionally disable the services gonetik never uses.\n\n" +
			"Register the device first with `device add --key-file`; that stores the key\n" +
			"without dialing. Then paste this script into the router's terminal, or\n" +
			"upload it and `/import file=<name>.rsc`. Nothing here touches the device:\n" +
			"it prints commands for you to run.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, st, logger, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			ctx := cmd.Context()

			dev, err := st.DeviceByName(ctx, args[0])
			if err != nil {
				return err
			}
			box, err := secret.LoadOrCreate(cfg.MasterKeyPath())
			if err != nil {
				return err
			}
			mgr := &fleet.Manager{Store: st, Box: box, Logger: logger}
			pub, credUser, err := mgr.PublicKey(ctx, dev)
			if err != nil {
				return err
			}
			script, err := fleet.ProvisionScript(pub, credUser, fleet.ProvisionOptions{
				Username: username, FromCIDR: from, Harden: harden, Comment: comment, Password: password, Profile: profile,
			})
			if err != nil {
				return err
			}
			if out != "" {
				if err := os.WriteFile(out, []byte(script), 0o600); err != nil {
					return err
				}
				fmt.Fprintf(os.Stderr, "wrote %s — paste it into %s, or upload and `/import file=%s`\n", out, dev.Name, out)
			} else {
				fmt.Print(script)
			}
			audit(ctx, st, "device.provision_script", dev.ID, map[string]any{
				"device": dev.Name, "user": credUser, "harden": harden, "from": from, "profile": profile,
			})
			return nil
		},
	}
	cmd.Flags().StringVarP(&out, "out", "o", "", "write the script to a file instead of stdout")
	cmd.Flags().StringVar(&profile, "profile", "management", "setup profile: management (full access), backup (exports) or backup-binary (adds user management, test tools and file transfer); backup profiles require --from")
	cmd.Flags().StringVar(&from, "from", "", "restrict the router account to this source CIDR (the host running gonetik)")
	cmd.Flags().StringVar(&username, "username", "", "router username (defaults to the device credential's)")
	cmd.Flags().StringVar(&comment, "comment", "", "comment to set on the router user")
	cmd.Flags().StringVar(&password, "password", "", "router account password (default: random and unrecorded; gonetik uses the key)")
	cmd.Flags().BoolVar(&harden, "harden", false, "also disable telnet, ftp, www and the plaintext api")
	return cmd
}
