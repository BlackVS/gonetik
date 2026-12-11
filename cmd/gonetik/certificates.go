package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/BlackVS/gonetik/internal/config"
	"github.com/BlackVS/gonetik/internal/driver"
	"github.com/BlackVS/gonetik/internal/fleet"
	"github.com/BlackVS/gonetik/internal/jobs"
	"github.com/BlackVS/gonetik/internal/notify"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/stateaccess"
	"github.com/spf13/cobra"
)

func deviceCertificatesCmd(cfgPath *string) *cobra.Command {
	return certificateInspectionCmd(func(ctx context.Context, name string) (driver.CertificateInventory, error) {
		cfg, err := config.LoadWithNotifications(*cfgPath, notificationAdapters())
		if err != nil {
			return driver.CertificateInventory{}, err
		}
		if err = stateaccess.CheckRecoveryGate(cfg.DataDir); err != nil {
			return driver.CertificateInventory{}, err
		}
		// Require existing service state; do not create keys or a blob store.
		// Normal local database initialization, device leases and TOFU still apply.
		if _, err := os.Stat(cfg.DBPath()); err != nil {
			return driver.CertificateInventory{}, fmt.Errorf("certificate inspection requires an existing database")
		}
		key, err := os.ReadFile(cfg.MasterKeyPath())
		if err != nil {
			return driver.CertificateInventory{}, fmt.Errorf("certificate inspection requires an existing master key")
		}
		box, err := secret.New(key)
		if err != nil {
			return driver.CertificateInventory{}, fmt.Errorf("certificate inspection requires a valid master key")
		}
		_, st, logger, err := openConfig(cfg)
		if err != nil {
			return driver.CertificateInventory{}, err
		}
		defer st.Close()
		dev, err := st.DeviceByName(ctx, name)
		if err != nil {
			return driver.CertificateInventory{}, fmt.Errorf("device not found")
		}
		e := jobs.New(st, &fleet.Manager{Store: st, Box: box, Logger: logger}, notify.Nop{}, logger, cfg.Jobs.Workers)
		return e.InspectCertificates(ctx, dev)
	})
}

func certificateInspectionCmd(read func(context.Context, string) (driver.CertificateInventory, error)) *cobra.Command {
	return &cobra.Command{Use: "certificates <name>", Short: "Inspect certificate metadata as JSON (no export or key retrieval)", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		result, err := read(cmd.Context(), args[0])
		if result.State != "" {
			if writeErr := json.NewEncoder(cmd.OutOrStdout()).Encode(result); writeErr != nil {
				return writeErr
			}
		}
		return err
	}}
}
