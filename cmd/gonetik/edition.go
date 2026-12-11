package main

import (
	"encoding/json"
	"github.com/BlackVS/gonetik/internal/edition"
	"github.com/spf13/cobra"
)

func editionCmd() *cobra.Command {
	return &cobra.Command{Use: "edition", Short: "Show compiled local capabilities (no subscription lookup)", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(edition.Info())
	}}
}
