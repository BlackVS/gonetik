//go:build !linux

package main

import (
	"errors"
	"github.com/spf13/cobra"
)

func executeUpgrade(*cobra.Command, upgradeOptions) error {
	return errors.New("service upgrades currently support installer-managed Linux systemd hosts")
}

func addTLSCommands(*cobra.Command) {}

func addUpgradePlatformCommands(*cobra.Command) {}
