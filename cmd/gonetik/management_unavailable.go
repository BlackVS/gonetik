//go:build !gonetik_home && !gonetik_pro

package main

import (
	"github.com/BlackVS/gonetik/internal/capability"
	"github.com/spf13/cobra"
)

func fwCmd(*string) *cobra.Command     { return unavailableCommand("fw", capability.Firewall) }
func changeCmd(*string) *cobra.Command { return unavailableCommand("change", capability.Changes) }
func wgCmd(*string) *cobra.Command     { return unavailableCommand("wg", capability.WireGuard) }
