package main

import (
	"io"

	"github.com/BlackVS/gonetik/internal/legalnotices"
	"github.com/spf13/cobra"
)

func licensesCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "licenses",
		Short: "Print bundled third-party licenses and notices (no configuration required)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, err := io.WriteString(cmd.OutOrStdout(), legalnotices.Text)
			return err
		},
	}
}
