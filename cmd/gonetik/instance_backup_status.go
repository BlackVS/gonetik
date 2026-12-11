package main

import (
	"encoding/json"
	"errors"
	"github.com/BlackVS/gonetik/internal/instancebackup"
	"github.com/spf13/cobra"
	"os"
)

// Reading retained coordinator history is available without its executor.
func instanceBackupStatusCmd() *cobra.Command {
	var stateDir string
	status := &cobra.Command{Use: "status", Short: "Print the last attempt, the last success and any pending run", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		// A mistyped directory must not read as "no backup has ever run".
		if info, err := os.Stat(stateDir); stateDir == "" || err != nil || !info.IsDir() {
			return errors.New("supply --state-dir, the coordinator's existing state directory")
		}
		state, err := instancebackup.Load(stateDir)
		if err != nil {
			return err
		}
		encoder := json.NewEncoder(cmd.OutOrStdout())
		encoder.SetIndent("", "  ")
		return encoder.Encode(state)
	}}
	status.Flags().StringVar(&stateDir, "state-dir", "", "coordinator directory holding state.json")

	return status
}
