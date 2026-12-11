package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/BlackVS/gonetik/internal/advisory"
	"github.com/BlackVS/gonetik/internal/config"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/jobs"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

// checkChainFlag rejects a --channel RouterOS would not recognise.
//
// The value is not just a query parameter: gonetik writes it to the router
// with `/system/package/update/set channel=...` and it STAYS there. A typo is
// therefore not a failed command but a device left pointing at a chain that
// does not exist, which the next campaign reads back as the device's own
// choice. Catch it at the command line, where the operator can still fix it.
func checkChainFlag(channel string) error {
	if channel == "" || domain.KnownChain(channel) {
		return nil
	}
	return fmt.Errorf("unknown release chain %q: want %s", channel, domain.ChainChoices())
}

func updateCmd(cfgPath *string) *cobra.Command {
	update := &cobra.Command{Use: "update", Short: "RouterOS updates and campaigns"}

	var channel string
	check := &cobra.Command{
		Use:   "check <device>",
		Short: "Check a device for an available RouterOS update (live)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkChainFlag(channel); err != nil {
				return err
			}
			cfg, st, logger, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			e, err := buildEngine(cfg, st, logger)
			if err != nil {
				return err
			}
			dev, err := st.DeviceByName(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			status, err := e.CheckDevice(cmd.Context(), dev, channel)
			if err != nil {
				return err
			}
			avail := "up to date"
			if status.Available {
				avail = "UPDATE AVAILABLE"
			}
			fmt.Printf("%-16s installed=%-8s latest=%-8s channel=%-8s %s\n",
				dev.Name, status.Installed, status.Latest, status.Channel, avail)
			return nil
		},
	}
	check.Flags().StringVar(&channel, "channel", "",
		"switch the device to this release chain first: "+domain.ChainChoices()+
			" (default: leave the device on its own chain)")

	compliance := &cobra.Command{
		Use:   "compliance",
		Short: "Fleet RouterOS version report (from stored facts)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, st, logger, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			e, err := buildEngine(cfg, st, logger)
			if err != nil {
				return err
			}
			target, _ := cmd.Flags().GetString("target")
			rep, err := e.Compliance(cmd.Context(), target)
			if err != nil {
				return err
			}
			fmt.Printf("fleet: %d devices\n", rep.Total)
			if target != "" {
				fmt.Printf("on target %s: %d/%d\n", target, rep.Compliant, rep.Total)
			}
			for _, row := range rep.ByVersion {
				fmt.Printf("  %-10s %3d  %s\n", row.Version, row.Count, joinMax(row.Devices, 6))
			}
			return nil
		},
	}
	compliance.Flags().String("target", "", "target version to measure compliance against")

	update.AddCommand(check, compliance, advisoriesCmd(cfgPath), campaignCmd(cfgPath))
	return update
}

func campaignCmd(cfgPath *string) *cobra.Command {
	campaign := &cobra.Command{Use: "campaign", Short: "Staged fleet update campaigns"}

	var target, channel, canaryGroup string
	var tags, deviceNames []string
	var batch, soak int
	var upgradeFirmware bool
	create := &cobra.Command{
		Use:   "create <name>",
		Short: "Plan a campaign: assign canary + waves (does not start it)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkChainFlag(channel); err != nil {
				return err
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

			var canaryID int64
			if canaryGroup != "" {
				if canaryID, err = st.GroupByName(ctx, canaryGroup); err != nil {
					return err
				}
				if canaryID == 0 {
					return fmt.Errorf("device group %q not found", canaryGroup)
				}
			}
			sel := domain.TargetSelector{Tags: tags}
			for _, n := range deviceNames {
				d, err := st.DeviceByName(ctx, n)
				if err != nil {
					return fmt.Errorf("device %s: %w", n, err)
				}
				sel.Devices = append(sel.Devices, d.ID)
			}
			id, err := e.PlanCampaign(ctx, domain.UpdateCampaign{
				Name: args[0], TargetVersion: target, Channel: channel,
				CanaryGroupID: canaryID, SoakMinutes: soak, BatchSize: batch,
				UpgradeFirmware: upgradeFirmware,
			}, sel)
			if err != nil {
				return err
			}
			audit(ctx, st, "campaign.create", 0, map[string]any{"id": id, "name": args[0], "target": target})
			fmt.Printf("campaign %d (%s) planned; review with 'update campaign status %d', run with 'update campaign run %d'\n", id, args[0], id, id)
			return nil
		},
	}
	create.Flags().StringVar(&target, "target", "", "target RouterOS version, e.g. 7.23.1 (verified after each upgrade)")
	create.Flags().StringVar(&channel, "channel", "",
		"switch each device to this release chain first: "+domain.ChainChoices()+
			" (default: leave each device on its own chain)")
	create.Flags().StringVar(&canaryGroup, "canary-group", "", "device group whose members upgrade first (wave 0)")
	create.Flags().StringSliceVar(&tags, "tags", nil, "target devices by tag")
	create.Flags().StringSliceVar(&deviceNames, "devices", nil, "target devices by name (empty selector = all)")
	create.Flags().IntVar(&batch, "batch", 5, "devices per wave after canary")
	create.Flags().IntVar(&soak, "soak", 30, "minutes to soak + health-check after the canary wave")
	create.Flags().BoolVar(&upgradeFirmware, "upgrade-firmware", false, "after each verified OS update, also upgrade RouterBOOT (adds a second reboot per device)")

	list := &cobra.Command{
		Use:   "list",
		Short: "List campaigns",
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, st, _, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			camps, err := st.ListCampaigns(cmd.Context())
			if err != nil {
				return err
			}
			for _, c := range camps {
				fmt.Printf("%-4d %-20s target=%-8s %-12s (%s)\n", c.ID, c.Name, c.TargetVersion, c.State, c.Channel)
			}
			return nil
		},
	}

	status := &cobra.Command{
		Use:   "status <id>",
		Short: "Show a campaign's per-device progress",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, st, _, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			ctx := cmd.Context()
			id, err := parseInt64(args[0])
			if err != nil {
				return err
			}
			c, err := st.GetCampaign(ctx, id)
			if err != nil {
				return err
			}
			fmt.Printf("campaign %d %q  target=%s  state=%s\n", c.ID, c.Name, c.TargetVersion, c.State)
			cds, err := st.CampaignDevices(ctx, id)
			if err != nil {
				return err
			}
			for _, cd := range cds {
				dev, derr := st.GetDevice(ctx, cd.DeviceID)
				if derr != nil {
					// Naming the row is the whole point of this command; a
					// blank name is worse than an obvious placeholder.
					dev.Name = fmt.Sprintf("device %d (not found: %v)", cd.DeviceID, derr)
				}
				line := fmt.Sprintf("  wave %d  %-16s %-10s %s->%s", cd.Wave, dev.Name, cd.State, cd.FromVersion, cd.ToVersion)
				if cd.Error != "" {
					line += "  ERR: " + cd.Error
				}
				fmt.Println(line)
			}
			return nil
		},
	}

	run := &cobra.Command{
		Use:   "run <id>",
		Short: "Execute a campaign (canary -> soak -> waves; DESTRUCTIVE, reboots devices)",
		Long: "Execute a campaign: canary wave, soak, then the remaining waves.\n\n" +
			"Exits non-zero if the run finished with something to act on:\n" +
			"  - devices it could not confirm are on the target (another release line, or a\n" +
			"    version it could not judge),\n" +
			"  - devices it could not read at all,\n" +
			"  - or a per-device tally it could not read back.\n\n" +
			"A resume will not revisit the first two: check them, or re-plan for their line.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			confirm, _ := cmd.Flags().GetBool("confirm")
			cfg, st, logger, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			ctx := cmd.Context()
			id, err := parseInt64(args[0])
			if err != nil {
				return err
			}
			c, err := st.GetCampaign(ctx, id)
			if err != nil {
				return err
			}
			if !confirm {
				// This preview is what the operator confirms against, so a
				// read that failed must not render as "0 devices". Refusing
				// costs a retry; printing zero invites a --confirm on a blast
				// radius nobody actually saw.
				cds, err := st.CampaignDevices(ctx, id)
				if err != nil {
					return fmt.Errorf("cannot show what campaign %d would do: %w", id, err)
				}
				fmt.Printf("Campaign %d %q upgrades %d device(s) to %s, rebooting each.\n", c.ID, c.Name, len(cds), c.TargetVersion)
				fmt.Printf("Canary wave runs first, then a %d-min soak, then waves of %d. Re-run with --confirm.\n", c.SoakMinutes, c.BatchSize)
				return nil
			}
			return driveCampaign(ctx, cfg, st, logger, "campaign.run", id,
				func(e *jobs.Engine) error { return e.RunCampaign(ctx, id) })
		},
	}
	run.Flags().Bool("confirm", false, "actually run the destructive campaign")

	abort := &cobra.Command{
		Use:   "abort <id>",
		Short: "Abort a campaign (a running one stops between devices, never mid-install)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			confirm, _ := cmd.Flags().GetBool("confirm")
			cfg, st, logger, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			ctx := cmd.Context()
			id, err := parseInt64(args[0])
			if err != nil {
				return err
			}
			c, err := st.GetCampaign(ctx, id)
			if err != nil {
				return err
			}
			if !confirm {
				fmt.Printf("Campaign %d %q is %s. Aborting is final: it cannot be resumed afterwards.\n", c.ID, c.Name, c.State)
				fmt.Printf("A running campaign stops after the device currently upgrading. Re-run with --confirm.\n")
				return nil
			}
			e, err := buildEngine(cfg, st, logger)
			if err != nil {
				return err
			}
			if err := e.AbortCampaign(ctx, id); err != nil {
				return err
			}
			audit(ctx, st, "campaign.abort", 0, map[string]any{"id": id})
			fmt.Printf("campaign %d aborted\n", id)
			return nil
		},
	}
	abort.Flags().Bool("confirm", false, "actually abort the campaign")

	resume := &cobra.Command{
		Use:   "resume <id>",
		Short: "Resume a paused campaign or verify manual firmware activation (remaining devices may reboot)",
		Long: "Resume a frozen campaign: failed devices are retried and the rollout continues.\n\n" +
			"Same exit rule as `run` — non-zero if it finished with something to act on.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			confirm, _ := cmd.Flags().GetBool("confirm")
			cfg, st, logger, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			ctx := cmd.Context()
			id, err := parseInt64(args[0])
			if err != nil {
				return err
			}
			c, err := st.GetCampaign(ctx, id)
			if err != nil {
				return err
			}
			if !confirm {
				if c.State == domain.CampaignAwaitingReboot {
					fmt.Println("Verify recorded OS and firmware after the administrator reboot. Staged devices will not be installed or rebooted again; remaining devices may update and reboot.")
				}
				cds, err := st.CampaignDevices(ctx, id)
				if err != nil {
					return fmt.Errorf("cannot show what resuming campaign %d would do: %w", id, err)
				}
				var failed, remaining int
				for _, cd := range cds {
					switch cd.State {
					case domain.CDFailed:
						failed++
					case domain.CDPending:
						remaining++
					}
				}
				fmt.Printf("Campaign %d %q is %s: %d failed device(s) will be retried, %d still pending.\n",
					c.ID, c.Name, c.State, failed, remaining)
				fmt.Printf("Devices already upgraded are not touched. Re-run with --confirm.\n")
				return nil
			}
			return driveCampaign(ctx, cfg, st, logger, "campaign.resume", id,
				func(e *jobs.Engine) error { return e.ResumeCampaign(ctx, id) })
		},
	}
	resume.Flags().Bool("confirm", false, "actually resume the destructive campaign")

	campaign.AddCommand(create, list, status, run, abort, resume)
	return campaign
}

// driveCampaign is the whole tail of `campaign run` and `campaign resume`:
// build the engine, audit the attempt, do the thing, report what happened.
//
// The two commands differ in what they preview and in the audit action they
// record. They must not differ in anything else — ResumeCampaign ends in
// RunCampaign and returns exactly the same errors.
func driveCampaign(ctx context.Context, cfg *config.Config, st *sqlite.Store, logger *slog.Logger,
	action string, id int64, op func(*jobs.Engine) error) error {
	e, err := buildEngine(cfg, st, logger)
	if err != nil {
		return err
	}
	audit(ctx, st, action, 0, map[string]any{"id": id})
	return printCampaignRun(ctx, e, id, op(e))
}

// printCampaignRun prints how a campaign ended and returns what the shell
// should see, folding in whether the run itself failed.
func printCampaignRun(ctx context.Context, e *jobs.Engine, id int64, runErr error) error {
	if !campaignRunReports(runErr) {
		return runErr
	}
	res, tallyErr := e.CampaignTally(ctx, id)
	lines, exit := campaignOutcome(id, res, tallyErr)
	// Both reasons, never one: campaignOutcome's error names routers this
	// campaign will never come back to, and stderr is sometimes the only copy
	// an operator gets.
	return printLines(lines, bothErrs(runErr, exit))
}

// campaignRunReports answers whether a run that returned an error still leaves
// per-device counts worth printing.
//
// The counts have to be COMPLETE, not merely available. ErrFinishNotRecorded is
// the one error that guarantees it: every device result was recorded and only
// the campaign's own finish write failed. ErrDeviceResultsUnconfirmed does not
// — a row still mid-flight is counted in no category, so the totals would drop
// a router silently — and every other failure stopped the rollout partway,
// where a report describes a fleet the run never finished walking.
func campaignRunReports(runErr error) bool {
	return runErr == nil || errors.Is(runErr, jobs.ErrFinishNotRecorded)
}

// bothErrs keeps two reasons on ONE line. errors.Join separates with a
// newline and main prefixes only the first line with "gonetik: ", so a filter
// keyed on that prefix would drop the second half — which is the half naming
// unpatched routers.
func bothErrs(a, b error) error {
	switch {
	case a == nil:
		return b
	case b == nil:
		return a
	}
	return fmt.Errorf("%w; %w", a, b)
}

func printLines(lines []string, exit error) error {
	for _, line := range lines {
		fmt.Println(line)
	}
	return exit
}

// campaignOutcome is what an operator is told and what the shell is told, as
// one decision, because they depend on each other.
//
// Non-zero like `audit config`, `fw test` and `advisories`: a run that completed
// and found something to deal with. Both messages stand alone — main prints
// them to stderr, and a cron wrapper may mail nothing else — so each names the
// campaign and the next step. The stdout report is detail, never the only copy
// of the remedy.
func campaignOutcome(id int64, res jobs.CampaignOutcome, tallyErr error) ([]string, error) {
	// A tally nobody could read has no counts to report, so there is no report:
	// "0 upgraded, 0 skipped, 0 failed" would be a confident wrong answer.
	if tallyErr != nil {
		return nil, fmt.Errorf("campaign %d finished, but its per-device results could not be read "+
			"— run `gonetik update campaign status %d` to see how it ended: %w", id, id, tallyErr)
	}
	lines := campaignOutcomeLines(id, res)
	// Every category, in one error. Naming only the first would hide the second
	// from a wrapper that keeps stderr and nothing else, and both mean the same
	// thing: routers this campaign will never come back to.
	var short []string
	if res.NotCovered > 0 {
		short = append(short, fmt.Sprintf("%d it could not confirm are on the target (another "+
			"release line, or a version it could not judge)", res.NotCovered))
	}
	if res.Unread > 0 {
		short = append(short, fmt.Sprintf("%d it could not read at all", res.Unread))
	}
	if len(short) > 0 {
		return lines, fmt.Errorf("campaign %d finished with %s — a resume will not revisit them, so "+
			"check them or re-plan", id, strings.Join(short, ", and "))
	}
	return lines, nil
}

// campaignOutcomeLines builds that report. Split from the printing so the rule
// it exists to enforce — the counts are never omitted — is testable without a
// store, an engine or a device.
//
// It is only called when the tally was READ. A tally that failed has no counts
// to report, so it is carried by the returned error instead; printing
// "0 upgraded, 0 skipped, 0 failed" there would be a confident wrong answer on
// the one line that exists to keep a campaign honest.
func campaignOutcomeLines(id int64, res jobs.CampaignOutcome) []string {
	lines := []string{
		fmt.Sprintf("campaign %d complete: %d upgraded, %d skipped, %d failed",
			id, res.OK, res.Skipped, res.Failed),
	}
	// A device gonetik could not read is not one it chose to pass over, and no
	// resume revisits it. Saying so is the difference between "done" and "done,
	// and N routers are still unpatched".
	if res.Unread > 0 {
		lines = append(lines, fmt.Sprintf("  %d of those could not be read at all and are still "+
			"unpatched; a resume will not revisit them, so re-plan a campaign for them", res.Unread))
	}
	if res.NotCovered > 0 {
		lines = append(lines, fmt.Sprintf("  %d of those could not be confirmed on the target — "+
			"another release line, a pre-release, or a version gonetik could not judge; check them "+
			"or re-plan for their line", res.NotCovered))
	}
	if res.Skipped > 0 {
		lines = append(lines,
			fmt.Sprintf("  see `gonetik update campaign status %d` for why each device was skipped", id))
	}
	return lines
}

func joinMax(ss []string, n int) string {
	if len(ss) <= n {
		return fmt.Sprint(ss)
	}
	return fmt.Sprintf("%v +%d more", ss[:n], len(ss)-n)
}

// parseInt64 parses an id argument strictly. fmt.Sscan would accept trailing
// garbage — `change apply "5 6"` parsed as plan 5 — and these ids gate
// destructive, confirmation-guarded operations.
func parseInt64(s string) (int64, error) {
	return strconv.ParseInt(strings.TrimSpace(s), 10, 64)
}

// staleFeedAfter is how long a local advisory feed may go unchecked before
// its silence stops meaning anything.
const staleFeedAfter = 30 * 24 * time.Hour

// advisoriesCmd checks the fleet's recorded versions against a locally
// mirrored advisory feed (roadmap A2a).
func advisoriesCmd(cfgPath *string) *cobra.Command {
	var feed string
	var all bool
	cmd := &cobra.Command{
		Use:   "advisories",
		Short: "Check the fleet's RouterOS versions against a local security advisory feed (offline)",
		Long: "Match each device's recorded version against the version that fixes ITS OWN\n" +
			"release train. A device on 7.23.1 is fixed by 7.23.4, not by 7.24.2 — an operator\n" +
			"on a long-term train will not change trains to take a patch.\n\n" +
			"Reads stored facts and a local file: no device is dialled and nothing calls home.\n" +
			"Urgency comes from the feed, curated from what the vendor did, not from a CVSS\n" +
			"score — MikroTik's September 2026 advisory scored 6.3 while it shipped a fix for\n" +
			"every supported train at once.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, st, logger, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			if feed == "" {
				feed = cfg.AdvisoryFeedPath()
			}

			rows, age, err := jobs.New(st, nil, nil, logger, 1).SecurityAdvisories(cmd.Context(), feed)
			if errors.Is(err, os.ErrNotExist) {
				// Say what to do, not just what failed. A security check that
				// appears to work while telling you nothing is worse than one
				// that asks to be set up.
				return fmt.Errorf("no advisory feed at %s — start one from docs/advisories.example.yaml, "+
					"or point --feed at your own; nothing here fetches it for you", feed)
			}
			if err != nil {
				return err
			}
			// An offline feed fails by going quiet, not by being wrong: a file
			// nobody has refreshed reports "no findings" exactly as confidently
			// as a current one.
			if age > staleFeedAfter {
				fmt.Fprintf(os.Stderr, "warning: %s was last checked %d days ago — advisories published since are not in it\n",
					feed, int(age.Hours()/24))
			}
			var needing, unknown int
			for _, d := range rows {
				if len(d.Results) == 0 {
					if all {
						fmt.Printf("%-20s %-12s ok\n", d.Device, d.Version)
					}
					continue
				}
				version := d.Version
				if version == "" {
					version = "(unknown)"
				}
				fmt.Printf("%-20s %s\n", d.Device, version)
				for _, r := range d.Results {
					switch r.Verdict {
					case advisory.NeedsUpdate, advisory.NoFixForTrain:
						needing++
					case advisory.Unknown:
						unknown++
					}
					fmt.Printf("  [%-8s] %-16s %s\n", r.Advisory.Urgency, r.Verdict, r.Advisory.ID)
					fmt.Printf("             %s\n", r.Why)
					if r.Advisory.URL != "" {
						fmt.Printf("             %s\n", r.Advisory.URL)
					}
				}
			}
			if needing == 0 && unknown == 0 {
				fmt.Println("no device is behind a published security fix")
				return nil
			}
			if unknown > 0 {
				fmt.Fprintf(os.Stderr,
					"\n%d device(s) have no usable version on record, so they could not be judged — run `gonetik backup run --all` or a facts refresh\n", unknown)
			}
			if needing > 0 {
				// Non-zero like `audit config` and `fw test`: this is a finding
				// to act on, not a report to skim.
				return fmt.Errorf("%d device/advisory pair(s) need attention", needing)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&feed, "feed", "", "local advisory feed to match against (default: <data_dir>/advisories.yaml)")
	cmd.Flags().BoolVar(&all, "all", false, "list devices with nothing outstanding too")
	return cmd
}
