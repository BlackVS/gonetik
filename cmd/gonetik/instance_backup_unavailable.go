//go:build !gonetik_pro

package main

import (
	"github.com/BlackVS/gonetik/internal/capability"
	"github.com/spf13/cobra"
)

func instanceBackupCmd(_ *string) *cobra.Command {
	parent := &cobra.Command{Use: "backup", Short: "Inspect retained whole-service backup history"}
	parent.AddCommand(instanceBackupStatusCmd())
	for _, name := range []string{"run", "check", "notify", "remove-local"} {
		parent.AddCommand(unavailableCommand(name, capability.S3))
	}
	return parent
}
