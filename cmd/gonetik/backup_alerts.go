package main

import (
	"encoding/json"

	"github.com/spf13/cobra"

	"github.com/BlackVS/gonetik/internal/config"
)

func backupAlertsCmd(cfgPath *string) *cobra.Command {
	var limit int
	var destinations bool
	cmd := &cobra.Command{
		Use: "alerts", Short: "List scheduled-backup alert delivery status as JSON", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := config.LoadForBackupAlertStatus(*cfgPath)
			if err != nil {
				return err
			}
			_, st, _, err := openConfig(cfg)
			if err != nil {
				return err
			}
			defer st.Close()
			var alerts any
			if destinations {
				alerts, err = st.ListBackupAlertDeliveries(cmd.Context(), limit)
			} else {
				alerts, err = st.ListBackupAlerts(cmd.Context(), limit)
			}
			if err != nil {
				return err
			}
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			return enc.Encode(alerts)
		},
	}
	cmd.Flags().IntVar(&limit, "limit", 50, "maximum records (1-1000; otherwise 50)")
	cmd.Flags().BoolVar(&destinations, "destinations", false, "show routed outcomes for every destination instead of the legacy webhook view")
	return cmd
}
