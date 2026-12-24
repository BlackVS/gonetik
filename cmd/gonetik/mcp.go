package main

import (
	"errors"
	"os"

	"github.com/spf13/cobra"

	"github.com/BlackVS/gonetik/internal/mcpserver"
)

func mcpCmd(cfgPath *string) *cobra.Command {
	var allowDestructive, requireToken bool
	cmd := &cobra.Command{
		Use:   "mcp",
		Short: "Run the MCP server over stdio (for a local AI client)",
		Long: "Serves Gonetik's tools to an MCP client on stdio. Read-only tools run " +
			"directly; mutating tools require a two-step confirm. Destructive tools " +
			"(restore, campaign run/resume, change apply/rollback, WireGuard peer " +
			"add/remove/enable/disable — all reboot or reconfigure devices) additionally need " +
			"--allow-destructive.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if requireToken && os.Getenv("GONETIK_MCP_TOKEN") == "" {
				return errors.New("an agent token is required")
			}
			cfg, st, logger, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			engine, err := buildEngine(cfg, st, logger)
			if err != nil {
				return err
			}
			ms := mcpserver.New(st, engine, logger, allowDestructive)
			return ms.ServeStdio(cmd.Context(), version)
		},
	}
	cmd.Flags().BoolVar(&requireToken, "require-token", false, "refuse to start without GONETIK_MCP_TOKEN (agent profiles require Pro)")
	cmd.Flags().BoolVar(&allowDestructive, "allow-destructive", false, "allow destructive tools (restore, campaigns, change apply/rollback, WG peer add/remove/enable/disable) via MCP")
	return cmd
}
