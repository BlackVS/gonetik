package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/BlackVS/gonetik/internal/stateaccess"
	"github.com/spf13/cobra"
)

func instanceRecoveryCmd(cfgPath *string) *cobra.Command {
	parent := &cobra.Command{Use: "recovery", Short: "Recover a whole installation, inspect its quarantine and estimate the cost beforehand"}
	var directory string
	status := &cobra.Command{Use: "status", Short: "Read the recovery gate without opening service state", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if strings.TrimSpace(directory) == "" {
			return errors.New("an explicit --data-dir is required")
		}
		path, err := filepath.Abs(directory)
		if err != nil {
			return errors.New("invalid recovery data directory")
		}
		info, err := os.Stat(path)
		if err != nil || !info.IsDir() {
			return errors.New("recovery data directory must already exist")
		}
		err = stateaccess.CheckRecoveryGate(path)
		pending := errors.Is(err, stateaccess.ErrRecoveryPending)
		if err != nil && !pending {
			return err
		}
		return json.NewEncoder(cmd.OutOrStdout()).Encode(struct {
			Quarantined bool `json:"quarantined"`
		}{Quarantined: pending})
	}}
	status.Flags().StringVar(&directory, "data-dir", "", "existing data directory whose recovery gate should be inspected")
	parent.AddCommand(status, instanceRecoveryEstimateCmd(cfgPath), instanceRecoveryStageCmd(), instanceRecoveryDiscardCmd(), instanceRecoveryPrepareCmd(), instanceRecoveryValidateCmd(), instanceRecoveryInstallCmd(false), instanceRecoveryInstallCmd(true))
	return parent
}
