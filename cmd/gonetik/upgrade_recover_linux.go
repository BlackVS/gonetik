//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/BlackVS/gonetik/internal/selfupdate"
	"github.com/BlackVS/gonetik/internal/stateaccess"
	"github.com/spf13/cobra"
)

func upgradeRecoverCmd() *cobra.Command {
	var confirm bool
	cmd := &cobra.Command{Use: "recover", Short: "Inspect or explicitly resume startup after an interrupted upgrade", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		ctx, cancel := context.WithTimeout(cmd.Context(), 5*time.Minute)
		defer cancel()
		host, err := upgradeHostPlan(ctx)
		if err != nil {
			return err
		}
		if err = prepareUpgradeDirectory(); err != nil {
			return err
		}
		lockCtx, stop := context.WithTimeout(ctx, time.Second)
		guard, err := stateaccess.LockFile(lockCtx, filepath.Join(upgradeStateDir, ".upgrade.lock"))
		stop()
		if err != nil {
			return err
		}
		defer guard.Close()
		op, err := selfupdate.ReadOperation(upgradeStateDir)
		if err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Upgrade %s: phase %s, target %s.\nRetained rollback: %s\n", op.ID, op.Phase, op.Version, op.BackupDir)
		if op.Phase == "recovery_required" && op.RecoveryPrevious && !op.StateMutation {
			cmd.Printf("Recovery will verify and restart the previous version %s. The upgrade did not complete.\n", op.Previous.Release.Version)
		}
		if !confirm {
			cmd.Println("To resume startup of the recorded binary, run gonetik upgrade recover --confirm. This stops the service, checks exclusive state access, restarts and verifies it. It does not restore backups or discard state.")
			return nil
		}
		maintenance, err := upgradeMaintenanceLock(ctx)
		if err != nil {
			return err
		}
		defer maintenance.Close()
		op, err = selfupdate.Recover(ctx, upgradeStateDir, host)
		if err != nil {
			return errors.Join(errors.New("recovery did not complete; inspect the retained rollback copy before restoring matching binary and state"), err)
		}
		cmd.Printf("Recovery verified: %s. No state was restored.\n", op.Phase)
		return restartUpgradeHelper(ctx)
	}}
	cmd.Flags().BoolVar(&confirm, "confirm", false, "approve service stop, recorded-binary restart and HTTPS verification without restoring state")
	return cmd
}
