package main

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/BlackVS/gonetik/internal/config"
	"github.com/BlackVS/gonetik/internal/jobs"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

func keyCmd(cfgPath *string) *cobra.Command {
	key := &cobra.Command{Use: "key", Short: "Master key management"}

	var confirm bool
	rotate := &cobra.Command{
		Use:   "rotate",
		Short: "Rotate the master key, re-encrypting every secret that depends on it",
		Long: `Generates a new master key and re-encrypts everything sealed under the old
one: credentials, binary-backup and certificate-capture passwords, retained WireGuard peer keys, user
TOTP seeds, and the blob store's contents (binary router backups). Config
snapshots are unaffected (they are compressed, not encrypted).

STOP THE DAEMON AND OTHER COMMANDS FIRST. Rotation requires exclusive ownership
of the data directory. Ordinary startup refuses an unfinished rotation until
this command resumes and completes it.

Crash-safe: if interrupted partway, re-running this command resumes with the
same in-progress key rather than starting over, so nothing already migrated
is orphaned.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !confirm {
				fmt.Println("This generates a new master key and re-encrypts every credential, binary-backup or certificate-capture")
				fmt.Println("password, retained WireGuard peer key, user TOTP seed, and blob-store file under it.")
				fmt.Println("Stop the daemon and other commands before proceeding.")
				fmt.Println("Re-run with --confirm to proceed.")
				return nil
			}
			cfg, err := config.LoadWithNotifications(*cfgPath, notificationAdapters())
			if err != nil {
				return err
			}
			logger, err := newLogger(cfg)
			if err != nil {
				return err
			}
			st, err := sqlite.OpenForRotation(cmd.Context(), cfg.DBPath())
			if err != nil {
				return err
			}
			defer st.Close()
			ctx := cmd.Context()
			if err := jobs.RotateMasterKey(ctx, st, cfg.BlobDir(), cfg.MasterKeyPath(), logger); err != nil {
				return err
			}
			audit(ctx, st, "key.rotate", 0, map[string]any{})
			fmt.Println("master key rotated — the daemon can now be started")
			return nil
		},
	}
	rotate.Flags().BoolVar(&confirm, "confirm", false, "actually rotate the key")

	key.AddCommand(rotate)
	return key
}
