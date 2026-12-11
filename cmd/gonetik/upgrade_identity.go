package main

import (
	"encoding/json"
	"github.com/BlackVS/gonetik/internal/edition"
	"github.com/BlackVS/gonetik/internal/selfupdate"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/spf13/cobra"
	"runtime"
)

// Release builds stamp the exact source tree in addition to the source commit.
var sourceTree = "unknown"

func compiledUpgradeIdentity() selfupdate.Identity {
	e := edition.Info()
	lo, hi := sqlite.SupportedSchemaRange()
	return selfupdate.Identity{Product: "gonetik", Edition: e.Edition, Version: version,
		Commit: commit, SourceTree: sourceTree, CapabilityDigest: e.CapabilityDigest,
		SchemaMin: lo, SchemaMax: hi, OS: runtime.GOOS, Arch: runtime.GOARCH}
}

func upgradeIdentityCmd() *cobra.Command {
	return &cobra.Command{Use: "upgrade-identity", Short: "Show compiled release and schema identity without opening state", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return json.NewEncoder(cmd.OutOrStdout()).Encode(compiledUpgradeIdentity())
		}}
}
