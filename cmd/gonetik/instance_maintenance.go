package main

import (
	"encoding/json"
	"errors"
	"os"

	"github.com/BlackVS/gonetik/internal/config"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/spf13/cobra"
)

func instanceMaintenanceCmd(cfgPath *string) *cobra.Command {
	parent := &cobra.Command{Use: "maintenance", Short: "Inspect or suspend automatic retention and failed-copy cleanup"}
	for _, action := range []string{"status", "hold", "resume"} {
		var confirm bool
		c := &cobra.Command{Use: action, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
			changing := action != "status"
			if changing && !confirm {
				return errors.New("--confirm is required; this changes automatic retention and failed-copy cleanup; stop the service first")
			}
			cfg, err := config.LoadWithNotifications(*cfgPath, notificationAdapters())
			if err != nil {
				return err
			}
			// This control is for an existing installation, never implicit initialization.
			info, err := os.Stat(cfg.DBPath())
			if err != nil || !info.Mode().IsRegular() {
				return errors.New("maintenance requires an existing database")
			}
			var st *sqlite.Store
			if changing {
				st, err = sqlite.OpenForMaintenance(cmd.Context(), cfg.DBPath())
			} else {
				st, err = sqlite.Open(cfg.DBPath())
			}
			if err != nil {
				return err
			}
			defer st.Close()
			if changing {
				if err = st.SetMaintenanceHold(cmd.Context(), action == "hold", "cli"); err != nil {
					return err
				}
			}
			h, err := st.GetMaintenanceHold(cmd.Context())
			if err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(h)
		}}
		if action != "status" {
			c.Flags().BoolVar(&confirm, "confirm", false, "confirm changing automatic retention and failed-copy cleanup after stopping the service")
		}
		parent.AddCommand(c)
	}
	return parent
}
