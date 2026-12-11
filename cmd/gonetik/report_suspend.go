package main

import (
	"encoding/json"
	"errors"
	"os"

	"github.com/BlackVS/gonetik/internal/config"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/spf13/cobra"
)

func suspendReportsCmd(cfgPath *string) *cobra.Command {
	var confirm bool
	cmd := &cobra.Command{Use: "suspend-reports", Short: "Stop all report schedules and pending report runs offline; preserve their history", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if !confirm {
			return errors.New("--confirm is required: this disables all report schedules and cancels queued/running reports; stop the service first. Prior SMTP submissions may already have been accepted. Other notifications remain enabled")
		}
		cfg, err := config.LoadForReportSuspension(*cfgPath)
		if err != nil {
			return err
		}
		info, err := os.Stat(cfg.DBPath())
		if err != nil || !info.Mode().IsRegular() {
			return errors.New("report suspension requires an existing database")
		}
		st, err := sqlite.OpenForMaintenance(cmd.Context(), cfg.DBPath())
		if err != nil {
			return err
		}
		defer st.Close()
		result, err := st.SuspendReports(cmd.Context())
		if err != nil {
			return err
		}
		return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
	}}
	cmd.Flags().BoolVar(&confirm, "confirm", false, "disable every report schedule and cancel pending report runs after stopping the service; retain history and prior submission uncertainty")
	return cmd
}
