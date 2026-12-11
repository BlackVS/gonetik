package main

import (
	"encoding/json"

	"github.com/BlackVS/gonetik/internal/recoveryexport"
	"github.com/spf13/cobra"
)

func instanceCapturePhaseCmd() *cobra.Command {
	var directory string
	cmd := &cobra.Command{Use: "phase", Short: "Print the recorded phase of a capture operation without changing it", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		phase, err := recoveryexport.InstanceCapturePhase(directory)
		if err != nil {
			return err
		}
		return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]string{"phase": phase})
	}}
	cmd.Flags().StringVar(&directory, "operation-dir", "", "capture operation directory")
	return cmd
}
