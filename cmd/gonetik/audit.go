package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/BlackVS/gonetik/internal/configaudit"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

func auditCmd(cfgPath *string) *cobra.Command {
	auditRoot := &cobra.Command{Use: "audit", Short: "Audit log"}

	var limit int
	var actor, action, deviceName string
	var since time.Duration
	list := &cobra.Command{
		Use:   "list",
		Short: "Show audit entries, newest first",
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, st, _, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			ctx := cmd.Context()
			f := sqlite.AuditFilter{Actor: actor, Action: action, Limit: limit}
			if deviceName != "" {
				dev, err := st.DeviceByName(ctx, deviceName)
				if err != nil {
					return err
				}
				f.DeviceID = dev.ID
			}
			if since > 0 {
				f.Since = time.Now().Add(-since)
			}
			entries, err := st.ListAudit(ctx, f)
			if err != nil {
				return err
			}
			for _, e := range entries {
				dev := ""
				if e.DeviceID != 0 {
					dev = fmt.Sprintf(" dev=%d", e.DeviceID)
				}
				fmt.Printf("%s  %-12s %-24s%s  %s\n",
					e.At.Local().Format("2006-01-02 15:04:05"), e.Actor, e.Action, dev, firstLine(e.Detail))
			}
			return nil
		},
	}
	list.Flags().IntVar(&limit, "limit", 50, "max entries to show")
	list.Flags().StringVar(&actor, "actor", "", "filter by actor (cli, mcp, api:<token>)")
	list.Flags().StringVar(&action, "action", "", "filter by action, e.g. restore.done")
	list.Flags().StringVar(&deviceName, "device", "", "filter by device name")
	list.Flags().DurationVar(&since, "since", 0, "only entries newer than this, e.g. 24h")

	auditRoot.AddCommand(list, auditRulesCmd())
	for _, ac := range auditCategories {
		auditRoot.AddCommand(auditRunCmd(cfgPath, ac.Use, ac.Short, ac.Cat))
	}
	return auditRoot
}

// auditCategories is each category's CLI face, declared once: the rules it
// selects, the subcommand that runs it, and what that subcommand does.
//
// Category names and subcommand names are NOT the same set — the security
// category runs as `audit config`, because that subcommand predates the
// category names — and `audit rules` has to print the runnable one. Both the
// commands and that hint are built from this table, so the printed command
// cannot drift from the registered one; there is only one copy to get wrong.
//
// What CAN still drift is this table against configaudit.Categories(): they
// are genuinely separate sources (one is the audit's model, one is the CLI's
// surface), and a category declared there with no entry here would be
// listable but unrunnable. That is what TestEveryAuditCategoryHasACommand
// pins.
var auditCategories = []struct {
	Cat   configaudit.Category
	Use   string
	Short string
}{
	{configaudit.CatSecurity, "config",
		"Rule-based security audit of stored config snapshots (offline; back up first for fresh results)"},
	{configaudit.CatLegacy, "legacy",
		"Find upgrade drift and legacy constructs in stored config snapshots (offline, version-aware)"},
	{configaudit.CatOperability, "operability",
		"Check whether a device could explain its own failure: persisted logging, a synchronised clock (offline)"},
}

// auditVerb is the subcommand that runs a category, or "" if the CLI exposes
// no command for it — which the invariant test refuses to let happen.
func auditVerb(c configaudit.Category) string {
	for _, ac := range auditCategories {
		if ac.Cat == c {
			return ac.Use
		}
	}
	return ""
}

// auditRunCmd builds one category's audit command: `audit config` (security)
// and `audit legacy` (upgrade drift) differ only in which rules they run and
// what they print, so they are one implementation. Both exit non-zero on
// findings, incomplete assessments or failures, suitable for a cron or CI gate.
func auditRunCmd(cfgPath *string, use, short string, cat configaudit.Category) *cobra.Command {
	var all bool
	cmd := &cobra.Command{
		Use:   use + " [device...]",
		Short: short,
		RunE: func(cmd *cobra.Command, args []string) error {
			if !all && len(args) == 0 {
				return fmt.Errorf("name devices or pass --all")
			}
			if all && len(args) > 0 {
				return fmt.Errorf("--all cannot be combined with device names")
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
			total, incomplete, failed := 0, 0, 0
			for _, dev := range devices {
				rep, err := e.AuditDeviceConfig(ctx, dev.ID, cat)
				if err != nil {
					failed++
					fmt.Fprintf(cmd.OutOrStdout(), "%-16s ERROR: %v\n", dev.Name, err)
					continue
				}
				if len(rep.Incomplete) > 0 {
					incomplete++
					fmt.Fprintf(cmd.OutOrStdout(), "%-16s INCOMPLETE (snapshot %d): %s\n", dev.Name, rep.SnapshotID, strings.Join(rep.Incomplete, " "))
				}
				ackNote := ""
				if n := len(rep.Acknowledged); n > 0 {
					ackNote = fmt.Sprintf(", %d acknowledged", n)
				}
				if rep.OK {
					fmt.Fprintf(cmd.OutOrStdout(), "%-16s OK (snapshot %d, RouterOS %s%s)\n", dev.Name, rep.SnapshotID, versionOrUnknown(rep.OSVersion), ackNote)
				} else {
					fmt.Fprintf(cmd.OutOrStdout(), "%-16s %d finding(s) (snapshot %d, RouterOS %s%s):\n",
						dev.Name, len(rep.Findings), rep.SnapshotID, versionOrUnknown(rep.OSVersion), ackNote)
					for _, f := range rep.Findings {
						total++
						fmt.Fprintf(cmd.OutOrStdout(), "  [%-6s] %-30s %s\n", f.Severity, f.RuleID, f.Message)
						if f.Fix != "" {
							fmt.Fprintf(cmd.OutOrStdout(), "           fix: %s\n", f.Fix)
						}
					}
				}
				// Acknowledged findings are shown but never counted: an accepted
				// risk stays visible (and revisitable) without failing the run.
				for _, a := range rep.Acknowledged {
					fmt.Fprintf(cmd.OutOrStdout(), "  [ack   ] %-30s %s — %s (%s)\n",
						a.Finding.RuleID, a.Finding.Message, a.Reason, a.DeclaredBy)
				}
			}
			if total > 0 || incomplete > 0 || failed > 0 {
				return fmt.Errorf("%d finding(s), %d incomplete assessment(s), %d failed assessment(s) across %d device(s)", total, incomplete, failed, len(devices))
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "audit every device")
	return cmd
}

func versionOrUnknown(v string) string {
	if v == "" {
		return "unknown"
	}
	return v
}

// auditRulesCmd prints every audit rule: the project's list of "what good
// looks like", generated from the rules themselves.
//
// A prose list of recommended settings kept beside the code drifts the moment
// a rule changes and nobody notices. This cannot drift, because it IS the
// rules — and it inverts the maintenance direction: a practice that is not
// covered becomes a new rule with a check, not a new paragraph.
func auditRulesCmd() *cobra.Command {
	var category string
	cmd := &cobra.Command{
		Use:   "rules",
		Short: "List every audit rule — what gonetik considers good practice, and checks",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			cats, ok := configaudit.ParseCategory(category)
			if !ok {
				return fmt.Errorf("unknown category %q: want %s", category, configaudit.CategoryChoices())
			}
			// ParseCategory returns nil for "all" — meaning "do not filter",
			// which RulesFor understands but a loop over categories does not.
			if len(cats) == 0 {
				cats = configaudit.Categories()
			}
			for _, c := range cats {
				rules := configaudit.RulesFor(c)
				configaudit.SortRules(rules)
				// The runnable command, not the category name: they differ for
				// security, and a listing that claims to be the reference
				// cannot hand out a command that errors.
				// Fprintf to cmd.OutOrStdout(), not cmd.Printf: cobra's Printf
				// writes to OutOrStdERR, so with no SetOut the whole listing
				// lands on stderr and `gonetik audit rules > file` writes an
				// empty file. This is both capturable by a test and
				// redirectable by a user — and this command's entire job is
				// the text it emits.
				fmt.Fprintf(cmd.OutOrStdout(), "\n%s (%d rules) — gonetik audit %s <device>\n",
					strings.ToUpper(string(c)), len(rules), auditVerb(c))
				for _, r := range rules {
					fmt.Fprintf(cmd.OutOrStdout(), "  [%-6s] %-28s %s\n", r.Severity, r.ID, r.Description)
				}
			}
			fmt.Fprintf(cmd.OutOrStdout(), "\nEach finding carries its own fix text where one is written.\n")
			return nil
		},
	}
	cmd.Flags().StringVar(&category, "category", "all", configaudit.CategoryChoices())
	return cmd
}
