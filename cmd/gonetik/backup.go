package main

import (
	"fmt"
	"github.com/BlackVS/gonetik/internal/edition"
	"log/slog"
	"strings"
	"time"

	"github.com/robfig/cron/v3"
	"github.com/spf13/cobra"

	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/config"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/fleet"
	"github.com/BlackVS/gonetik/internal/jobs"
	"github.com/BlackVS/gonetik/internal/notify"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/snapshot"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

// buildEngine assembles the execution engine the same way for the daemon
// and for direct CLI runs.
func buildEngine(cfg *config.Config, st *sqlite.Store, logger *slog.Logger) (*jobs.Engine, error) {
	destinations, err := notificationAdapters().Destinations(cfg.Notify)
	if err != nil {
		return nil, err
	}
	box, err := secret.LoadOrCreate(cfg.MasterKeyPath())
	if err != nil {
		return nil, err
	}
	blobStore, err := blob.NewOwned(cfg.BlobDir(), box, st.BlobWork)
	if err != nil {
		return nil, err
	}
	e := jobs.New(st, &fleet.Manager{Store: st, Box: box, Logger: logger}, notify.Nop{}, logger, cfg.Jobs.Workers)
	edition.Current().Configure(e)
	e.Notifier = e.GeneralNotifier()
	e.BackupAlerts = cfg.Notify.BackupAlerts
	e.BackupOverdue = cfg.Notify.BackupOverdue
	e.BackupDestinations = destinations
	hostNotifications := cfg.Notify
	e.HostNotifications = &hostNotifications
	e.Retention = jobs.Retention{
		ChangedDays:    cfg.Retention.ChangedDays,
		UnchangedDays:  cfg.Retention.UnchangedDays,
		BinaryDays:     cfg.Retention.BinaryDays,
		BinaryKeepLast: cfg.Retention.BinaryKeepLast,
		AuditDays:      cfg.Retention.AuditDays,
	}
	e.Blob = blobStore
	e.Box = box
	e.DataDir = cfg.DataDir
	e.DoHPrivateHosts = cfg.DoHPrivateHosts
	return e, nil
}

func backupCmd(cfgPath *string) *cobra.Command {
	backup := &cobra.Command{Use: "backup", Short: "Configuration backups"}

	var all, sensitive bool
	run := &cobra.Command{
		Use:   "run [device...]",
		Short: "Back up device configurations now (direct, no daemon needed)",
		RunE: func(cmd *cobra.Command, args []string) error {
			if !all && len(args) == 0 {
				return fmt.Errorf("name devices or pass --all")
			}
			cfg, st, logger, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			ctx := cmd.Context()
			e, err := buildEngine(cfg, st, logger)
			if err != nil {
				return err
			}

			var devices []domain.Device
			if all {
				if devices, err = st.ListDevices(ctx); err != nil {
					return err
				}
			} else {
				for _, name := range args {
					d, err := st.DeviceByName(ctx, name)
					if err != nil {
						return fmt.Errorf("device %s: %w", name, err)
					}
					devices = append(devices, d)
				}
			}

			failed := 0
			for _, dev := range devices {
				res, err := e.BackupDevice(ctx, dev, sensitive, domain.ReasonManual, 0)
				if err != nil {
					failed++
					fmt.Printf("%-16s ERROR: %v\n", dev.Name, err)
					continue
				}
				fmt.Printf("%-16s %s\n", dev.Name, res.Summary())
				audit(ctx, st, "backup.run", dev.ID, map[string]any{
					"changed": res.Changed, "snapshot_id": res.SnapshotID, "sensitive": sensitive,
				})
			}
			if failed > 0 {
				return fmt.Errorf("%d of %d devices failed", failed, len(devices))
			}
			return nil
		},
	}
	run.Flags().BoolVar(&all, "all", false, "back up every device")
	run.Flags().BoolVar(&sensitive, "sensitive", false, "restore-grade export incl. secrets (needs 'sensitive' policy)")
	backup.AddCommand(run)
	backup.AddCommand(binaryCmd(cfgPath))
	backup.AddCommand(backupAlertsCmd(cfgPath))
	backup.AddCommand(backupExportCmd())
	backup.AddCommand(backupCaptureCmd())
	backup.AddCommand(backupCopyCmd())
	backup.AddCommand(backupInspectS3Cmd())
	backup.AddCommand(backupRecoveryS3Cmd(cfgPath, false))
	backup.AddCommand(backupRecoveryS3Cmd(cfgPath, true))
	backup.AddCommand(backupAbortS3Cmd())
	backup.AddCommand(backupExternalCmd(cfgPath))
	backup.AddCommand(backupRecoveryLocalCmd(cfgPath))
	backup.AddCommand(backupRecoverCmd(cfgPath))
	return backup
}

func binaryCmd(cfgPath *string) *cobra.Command {
	binary := &cobra.Command{Use: "binary", Short: "Binary (.backup) backups"}

	run := &cobra.Command{
		Use:   "run <device>",
		Short: "Take an encrypted binary backup and store it",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, st, logger, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			ctx := cmd.Context()
			e, err := buildEngine(cfg, st, logger)
			if err != nil {
				return err
			}
			dev, err := st.DeviceByName(ctx, args[0])
			if err != nil {
				return err
			}
			res, err := e.BinaryBackup(ctx, dev, "manual")
			if err != nil {
				return err
			}
			audit(ctx, st, "binary_backup.run", dev.ID, map[string]any{"id": res.BackupID, "size": res.SizeBytes})
			fmt.Printf("binary backup %d stored (%d bytes, sha256 %s)\n", res.BackupID, res.SizeBytes, res.SHA256[:16])
			return nil
		},
	}

	list := &cobra.Command{
		Use:   "list <device>",
		Short: "List a device's binary backups",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, st, _, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			dev, err := st.DeviceByName(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			backups, err := st.ListBinaryBackups(cmd.Context(), dev.ID, 100)
			if err != nil {
				return err
			}
			for _, b := range backups {
				fmt.Printf("%-6d %s %8d B  ros=%-8s %s (%s)\n",
					b.ID, b.TakenAt.Local().Format("2006-01-02 15:04:05"),
					b.SizeBytes, b.OSVersion, b.SHA256[:12], b.Reason)
			}
			return nil
		},
	}

	binary.AddCommand(run, list)
	return binary
}

func restoreCmd(cfgPath *string) *cobra.Command {
	var backupID int64
	var confirm bool
	restore := &cobra.Command{
		Use:   "restore <device>",
		Short: "Restore a binary backup (DESTRUCTIVE: reboots the device)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, st, logger, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			ctx := cmd.Context()
			dev, err := st.DeviceByName(ctx, args[0])
			if err != nil {
				return err
			}
			if backupID == 0 {
				backups, err := st.ListBinaryBackups(ctx, dev.ID, 1)
				if err != nil {
					return err
				}
				if len(backups) == 0 {
					return fmt.Errorf("%s has no binary backups", dev.Name)
				}
				backupID = backups[0].ID
			}
			meta, _, _, err := st.GetBinaryBackup(ctx, backupID)
			if err != nil {
				return fmt.Errorf("backup %d: %w", backupID, err)
			}
			if meta.DeviceID != dev.ID {
				return fmt.Errorf("backup %d belongs to another device", backupID)
			}
			if !confirm {
				fmt.Printf("About to restore backup %d (%s, ros %s, %d bytes) onto %s.\n",
					backupID, meta.TakenAt.Local().Format("2006-01-02 15:04:05"),
					meta.OSVersion, meta.SizeBytes, dev.Name)
				fmt.Printf("This REBOOTS the device and takes a pre-restore safety backup first.\n")
				fmt.Printf("Re-run with --confirm to proceed.\n")
				return nil
			}
			e, err := buildEngine(cfg, st, logger)
			if err != nil {
				return err
			}
			audit(ctx, st, "restore.start", dev.ID, map[string]any{"backup_id": backupID})
			res, err := e.Restore(ctx, backupID)
			if err != nil {
				audit(ctx, st, "restore.failed", dev.ID, map[string]any{"backup_id": backupID, "error": err.Error()})
				return err
			}
			audit(ctx, st, "restore.done", dev.ID, map[string]any{
				"backup_id": backupID, "pre_restore_id": res.PreBackupID, "version": res.Version,
			})
			fmt.Printf("restored backup %d onto %s; device back online, ros %s (pre-restore safety backup %d)\n",
				backupID, dev.Name, res.Version, res.PreBackupID)
			return nil
		},
	}
	restore.Flags().Int64Var(&backupID, "backup", 0, "binary backup id (default: newest)")
	restore.Flags().BoolVar(&confirm, "confirm", false, "actually perform the destructive restore")
	return restore
}

func snapshotCmd(cfgPath *string) *cobra.Command {
	snap := &cobra.Command{Use: "snapshot", Short: "Config snapshot history"}

	list := &cobra.Command{
		Use:   "list <device>",
		Short: "List a device's snapshots",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, st, _, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			dev, err := st.DeviceByName(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			snaps, err := st.ListSnapshots(cmd.Context(), dev.ID, 100)
			if err != nil {
				return err
			}
			for _, s := range snaps {
				mark := " "
				if s.Changed {
					mark = "*"
				}
				fmt.Printf("%-6d %s %s %s ros=%s (%s) %s\n",
					s.ID, mark, s.TakenAt.Local().Format("2006-01-02 15:04:05"),
					s.SHA256[:12], s.OSVersion, s.Reason, s.ExportMode())
			}
			return nil
		},
	}

	var oldFlag, newFlag int64
	diff := &cobra.Command{
		Use:   "diff <device>",
		Short: "Diff two snapshots (default: latest and previous of the same export type)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, st, _, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			ctx := cmd.Context()
			dev, err := st.DeviceByName(ctx, args[0])
			if err != nil {
				return err
			}
			oldID, newID := oldFlag, newFlag
			if oldID == 0 || newID == 0 {
				oldID, newID, err = st.LatestSnapshotPair(ctx, dev.ID)
				if err != nil {
					return err
				}
				if oldID == 0 {
					return fmt.Errorf("need two snapshots of the same export type as the latest capture (or pass --old and --new)")
				}
			}
			text, err := diffSnapshots(cmd, st, oldID, newID)
			if err != nil {
				return err
			}
			if text == "" {
				fmt.Fprintln(cmd.OutOrStdout(), "no differences")
				return nil
			}
			fmt.Fprint(cmd.OutOrStdout(), text)
			return nil
		},
	}
	diff.Flags().Int64Var(&oldFlag, "old", 0, "older snapshot id")
	diff.Flags().Int64Var(&newFlag, "new", 0, "newer snapshot id")

	var exportID int64
	export := &cobra.Command{
		Use:   "export <device>",
		Short: "Print a snapshot's raw .rsc (default: latest)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, st, _, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			ctx := cmd.Context()
			id := exportID
			if id == 0 {
				dev, err := st.DeviceByName(ctx, args[0])
				if err != nil {
					return err
				}
				if id, _, err = st.LatestSnapshotMeta(ctx, dev.ID); err != nil {
					return err
				}
				if id == 0 {
					return fmt.Errorf("%s has no snapshots", dev.Name)
				}
			}
			rawZ, _, err := st.SnapshotBlobs(ctx, id)
			if err != nil {
				return err
			}
			raw, err := snapshot.Decompress(rawZ)
			if err != nil {
				return err
			}
			fmt.Print(raw)
			return nil
		},
	}
	export.Flags().Int64Var(&exportID, "id", 0, "snapshot id (default: device's latest)")

	snap.AddCommand(list, diff, export)
	return snap
}

func diffSnapshots(cmd *cobra.Command, st *sqlite.Store, oldID, newID int64) (string, error) {
	ctx := cmd.Context()
	_, oldZ, err := st.SnapshotBlobs(ctx, oldID)
	if err != nil {
		return "", fmt.Errorf("snapshot %d: %w", oldID, err)
	}
	_, newZ, err := st.SnapshotBlobs(ctx, newID)
	if err != nil {
		return "", fmt.Errorf("snapshot %d: %w", newID, err)
	}
	oldC, err := snapshot.Decompress(oldZ)
	if err != nil {
		return "", err
	}
	newC, err := snapshot.Decompress(newZ)
	if err != nil {
		return "", err
	}
	var c snapshot.Canonicalizer
	return snapshot.Render(c.Diff(c.Canonicalize(oldC), c.Canonicalize(newC))), nil
}

func jobCmd(cfgPath *string) *cobra.Command {
	job := &cobra.Command{Use: "job", Short: "Scheduled jobs"}

	var kind, cronExpr, channel string
	var tags, deviceNames []string
	var sensitive bool
	add := &cobra.Command{
		Use:   "add <name>",
		Short: "Create a scheduled job (picked up by a running daemon within a minute)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			switch domain.JobKind(kind) {
			case domain.JobConfigBackup, domain.JobBinaryBackup, domain.JobUpdateCheck, domain.JobFacts, domain.JobConfigAudit:
			default:
				return fmt.Errorf("unknown job kind %q (config_backup | binary_backup | update_check | facts | config_audit)", kind)
			}
			// A scheduled job writes its chain to every targeted device on
			// every tick, so an unvalidated typo here is worse than the same
			// typo on the ad-hoc command: it is re-applied nightly.
			if err := checkChainFlag(channel); err != nil {
				return err
			}
			if _, err := cron.ParseStandard(cronExpr); err != nil {
				return fmt.Errorf("invalid cron expression %q: %w", cronExpr, err)
			}
			_, st, _, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			ctx := cmd.Context()

			var sel domain.TargetSelector
			sel.Tags = tags
			for _, n := range deviceNames {
				d, err := st.DeviceByName(ctx, n)
				if err != nil {
					return fmt.Errorf("device %s: %w", n, err)
				}
				sel.Devices = append(sel.Devices, d.ID)
			}
			params := map[string]string{}
			if sensitive {
				params["sensitive"] = "true"
			}
			if channel != "" {
				params["channel"] = channel
			}
			id, err := st.CreateJobDef(ctx, domain.JobDefinition{
				Name: args[0], Kind: domain.JobKind(kind), CronExpr: cronExpr,
				Targets: sel, Params: params, Enabled: true,
			})
			if err != nil {
				return err
			}
			audit(ctx, st, "job.add", 0, map[string]any{"name": args[0], "kind": kind, "cron": cronExpr})
			fmt.Printf("job %d (%s) created — a running daemon picks it up within a minute\n", id, args[0])
			return nil
		},
	}
	add.Flags().StringVar(&kind, "kind", string(domain.JobConfigBackup), "config_backup | binary_backup | update_check | facts | config_audit")
	add.Flags().StringVar(&cronExpr, "cron", "", "cron expression, e.g. \"0 2 * * *\" (required)")
	add.Flags().StringSliceVar(&tags, "tags", nil, "target devices by tag")
	add.Flags().StringSliceVar(&deviceNames, "devices", nil, "target devices by name (empty selector = all)")
	add.Flags().BoolVar(&sensitive, "sensitive", false, "config_backup: restore-grade export")
	add.Flags().StringVar(&channel, "channel", "", "update_check: switch each device to this release chain first (default: leave each device on its own chain)")
	_ = add.MarkFlagRequired("cron")

	list := &cobra.Command{
		Use:   "list",
		Short: "List job definitions",
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, st, _, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			defs, err := st.ListJobDefs(cmd.Context())
			if err != nil {
				return err
			}
			for _, d := range defs {
				state := "enabled"
				if !d.Enabled {
					state = "disabled"
				}
				fmt.Printf("%-4d %-20s %-14s %-14q %s\n", d.ID, d.Name, d.Kind, d.CronExpr, state)
			}
			return nil
		},
	}

	var limit int
	runs := &cobra.Command{
		Use:   "runs",
		Short: "Show recent job runs",
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, st, _, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			rs, err := st.ListRuns(cmd.Context(), limit)
			if err != nil {
				return err
			}
			for _, r := range rs {
				line := fmt.Sprintf("%-6d %-14s dev=%-3d %-10s %s",
					r.ID, r.Kind, r.DeviceID, r.State, r.QueuedAt.Local().Format("01-02 15:04:05"))
				if r.State == domain.JobQueued && r.NextAttempt.After(time.Now()) {
					line += fmt.Sprintf(" retry@%s (attempt %d)", r.NextAttempt.Local().Format("15:04:05"), r.Attempt+1)
				}
				if r.Error != "" {
					line += " err=" + firstLine(r.Error)
				} else if r.Output != "" {
					line += " " + firstLine(r.Output)
				}
				fmt.Println(line)
			}
			return nil
		},
	}
	runs.Flags().IntVar(&limit, "limit", 30, "max runs to show")

	setEnabled := func(use, short string, enabled bool) *cobra.Command {
		return &cobra.Command{
			Use:   use + " <name>",
			Short: short,
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				_, st, _, err := open(*cfgPath)
				if err != nil {
					return err
				}
				defer st.Close()
				ctx := cmd.Context()
				id, err := st.JobDefByName(ctx, args[0])
				if err != nil {
					return err
				}
				if err := st.SetJobDefEnabled(ctx, id, enabled); err != nil {
					return err
				}
				audit(ctx, st, "job."+use, 0, map[string]any{"name": args[0]})
				fmt.Printf("job %s %sd — a running daemon picks it up within a minute\n", args[0], use)
				return nil
			},
		}
	}
	enable := setEnabled("enable", "Enable a job definition", true)
	disable := setEnabled("disable", "Disable a job definition (keeps it and its run history)", false)

	var delConfirm bool
	del := &cobra.Command{
		Use:   "delete <name>",
		Short: "Delete a job definition (past runs keep their history)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, st, _, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			ctx := cmd.Context()
			id, err := st.JobDefByName(ctx, args[0])
			if err != nil {
				return err
			}
			if !delConfirm {
				fmt.Printf("Deleting job %q removes its schedule permanently (run history is kept). Re-run with --confirm.\n", args[0])
				return nil
			}
			if err := st.DeleteJobDef(ctx, id); err != nil {
				return err
			}
			audit(ctx, st, "job.delete", 0, map[string]any{"name": args[0]})
			fmt.Printf("job %s deleted — a running daemon picks it up within a minute\n", args[0])
			return nil
		},
	}
	del.Flags().BoolVar(&delConfirm, "confirm", false, "actually delete the job definition")

	job.AddCommand(add, list, runs, enable, disable, del, suspendReportsCmd(cfgPath))
	return job
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 100 {
		s = s[:100] + "…"
	}
	return s
}
