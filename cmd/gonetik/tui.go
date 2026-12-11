package main

import (
	"os"

	"github.com/spf13/cobra"

	"github.com/BlackVS/gonetik/internal/jobs"
	"github.com/BlackVS/gonetik/internal/tui"
)

func tuiCmd(cfgPath *string) *cobra.Command {
	return &cobra.Command{
		Use:   "tui",
		Short: "Interactive terminal UI (devices, snapshots, diffs, on-demand backups)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, st, logger, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			// Enable actions only when this host already holds the master
			// key. Building the engine otherwise would CREATE a fresh key (and
			// blob dir) as a side effect of browsing — wrong on a workstation
			// that only has a copy of the database. Read-only still works.
			var e *jobs.Engine
			if _, statErr := os.Stat(cfg.MasterKeyPath()); statErr == nil {
				if e, err = buildEngine(cfg, st, logger); err != nil {
					logger.Warn("engine unavailable; TUI runs read-only", "error", err)
					e = nil
				}
			} else {
				logger.Info("no master key here; TUI runs read-only (backup action disabled)")
			}
			return tui.New(cmd.Context(), st, e).Run()
		},
	}
}
