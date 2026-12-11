package main

import (
	"github.com/BlackVS/gonetik/internal/capability"
	"github.com/spf13/cobra"
)

// Known but uncompiled commands return a stable capability error before reading
// flags, opening state or creating an intent. They are absent from ordinary help.
func unavailableCommand(name string, id capability.ID) *cobra.Command {
	return &cobra.Command{Use: name, Hidden: true, DisableFlagParsing: true, RunE: func(*cobra.Command, []string) error {
		return (capability.Set{}).Require(id)
	}}
}
