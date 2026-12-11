package main

import (
	"context"
	"fmt"
	"github.com/BlackVS/gonetik/internal/config"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/spf13/cobra"
)

func instanceCmd(cfgPath *string) *cobra.Command {
	cmd := &cobra.Command{Use: "instance", Short: "Manage local instance identity"}
	cmd.AddCommand(instanceSigningKeyCmd(cfgPath))
	cmd.AddCommand(instanceRecoveryKitCmd(cfgPath))
	cmd.AddCommand(instanceCaptureCmd(cfgPath))
	cmd.AddCommand(instanceRecoveryCmd(cfgPath))
	cmd.AddCommand(instanceMaintenanceCmd(cfgPath))
	cmd.AddCommand(instanceBackupCmd(cfgPath))
	archive := instanceArchiveCmd()
	archive.AddCommand(instanceArchiveCreateCmd(cfgPath))
	archive.AddCommand(instanceArchiveCopyCmd())
	cmd.AddCommand(archive)
	cmd.AddCommand(&cobra.Command{Use: "reset-url", Short: "Clear the saved public URL for the next service start", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		_, st, _, err := open(*cfgPath)
		if err != nil {
			return err
		}
		defer st.Close()
		saved, err := st.GetInstanceURL(cmd.Context())
		if err != nil {
			return err
		}
		if err = st.SaveInstanceURL(cmd.Context(), "", saved.Revision, "cli"); err != nil {
			return err
		}
		fmt.Fprintln(cmd.OutOrStdout(), "Saved public URL cleared. Host configuration will apply at the next service start; the running URL is unchanged.")
		return nil
	}})
	return cmd
}

func instanceURLAtStartup(ctx context.Context, st *sqlite.Store, hostURL string, environmentOverride bool) (string, error) {
	if environmentOverride {
		return hostURL, nil
	}
	saved, err := st.GetInstanceURL(ctx)
	if err != nil {
		return "", fmt.Errorf("load instance URL: %w", err)
	}
	if saved.PublicURL == "" {
		return hostURL, nil
	}
	value, err := config.NormalizeInstanceURL(saved.PublicURL)
	if err != nil {
		return "", fmt.Errorf("saved instance URL: %w", err)
	}
	return value, nil
}
