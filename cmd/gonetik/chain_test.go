package main

import (
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/jobs"
)

// --channel is not a query parameter. gonetik writes it to the router with
// `/system/package/update/set channel=...` and it STAYS there, so a typo is not
// a failed command but a device left pointing at a chain that does not exist —
// which the next unpinned campaign reads back as the device's own configured
// choice.
//
// The flag help has always listed the accepted chains; nothing checked them.
func TestChannelFlagRejectsAnUnknownChain(t *testing.T) {
	err := checkChainFlag("stabel")
	if err == nil {
		t.Fatal("a typo'd chain was accepted, and would be written to the device permanently")
	}
	if !strings.Contains(err.Error(), "stabel") {
		t.Errorf("the error should quote what was typed: %v", err)
	}
	for _, want := range []string{"stable", "long-term"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error should list the accepted chains (missing %q): %v", want, err)
		}
	}
}

// The guard must not block the ordinary cases, or --channel stops working.
func TestChannelFlagAcceptsEveryKnownChainAndTheDefault(t *testing.T) {
	// Empty is the default: leave the device on the chain it is already on.
	if err := checkChainFlag(""); err != nil {
		t.Errorf("the default (no switch) was refused: %v", err)
	}
	// Every chain in the domain table, including `upgrade` — naming it at the
	// command line is deliberate, which is exactly why the CLI accepts one the
	// web UI's picker does not offer.
	for _, c := range domain.ChainNames() {
		if err := checkChainFlag(c); err != nil {
			t.Errorf("checkChainFlag(%q) = %v, want nil", c, err)
		}
	}
}

// A campaign that finishes is not a campaign that patched anything: every
// device can be SKIPPED and the run still completes. An operator reading a bare
// "complete" would believe the fleet was updated, so the counts are never
// omitted - and `resume` needs this most, being the path most likely to end
// all-skipped, yet it printed the bare line for longer than `run` did.
func TestCampaignOutcomeAlwaysReportsTheCounts(t *testing.T) {
	// Three DISTINCT non-zero counts: with zeroes in two of the three
	// positions, swapping the upgraded and failed arguments produced an
	// identical line and survived the test - reporting 2 upgraded as 2 failed
	// is exactly the confident-and-wrong line this helper exists to prevent.
	lines := campaignOutcomeLines(7, jobs.CampaignOutcome{OK: 2, Skipped: 3, Failed: 5})
	if len(lines) == 0 {
		t.Fatal("no outcome reported at all")
	}
	if want := "campaign 7 complete: 2 upgraded, 3 skipped, 5 failed"; lines[0] != want {
		t.Errorf("outcome line =\n  %q\nwant\n  %q", lines[0], want)
	}
	// A skip is only actionable if the operator is told where the reason is.
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "campaign status 7") {
		t.Errorf("nothing points at the per-device reasons: %q", joined)
	}

	// A device gonetik could not read is not one it chose to pass over: no
	// resume revisits it, so reporting it as an ordinary skip is how a fleet
	// stops being patched without anyone noticing.
	unread := strings.Join(campaignOutcomeLines(7, jobs.CampaignOutcome{
		OK: 1, Skipped: 199, Unread: 199}), " | ")
	if !strings.Contains(unread, "199") || !strings.Contains(unread, "could not be read") {
		t.Errorf("a fleet nobody could read reported as ordinary skips: %q", unread)
	}

	// Nothing to explain when nothing was skipped.
	if got := campaignOutcomeLines(7, jobs.CampaignOutcome{OK: 2, Failed: 1}); len(got) != 1 {
		t.Errorf("outcome = %q, want just the tally when nothing was skipped", got)
	}

}

// checkChainFlag is only worth having if the commands that write a chain call
// it. Asserting the validator in isolation leaves it free to be unwired by any
// refactor of those RunE bodies - so drive the real cobra commands.
//
// Each of these runs before open(), so an invalid chain is rejected without
// touching a config file, a store or a device.
func TestEveryCommandThatWritesAChainValidatesIt(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"update check", []string{"update", "check", "r1", "--channel", "stabel"}},
		{"campaign create", []string{"update", "campaign", "create", "c", "--channel", "stabel"}},
		// The scheduled one matters most: it re-writes the chain to every
		// targeted device on every tick, not once.
		{"job add", []string{"job", "add", "nightly", "--kind", "update_check",
			"--cron", "0 2 * * *", "--channel", "stabel"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Point at a throwaway config. The guards run before open(), so a
			// passing test touches nothing — but the whole point is to fail
			// when a guard is REMOVED, and on that path config.Load("") finds
			// the developer's real data dir and plants a nightly job pushing a
			// bogus chain to the fleet. A test's failure mode must be safe too.
			root := rootCmd()
			root.SetArgs(append([]string{"-c", filepath.Join(t.TempDir(), "gonetik.yml")}, tc.args...))
			root.SetOut(io.Discard)
			root.SetErr(io.Discard)
			err := root.Execute()
			if err == nil {
				t.Fatalf("%s accepted --channel stabel: the typo is written to the device with "+
					"`/system/package/update/set` and stays there", tc.name)
			}
			if !strings.Contains(err.Error(), "stabel") {
				t.Errorf("%s failed for an unrelated reason, so this proves nothing about the "+
					"chain guard: %v", tc.name, err)
			}
		})
	}
}

// The report and the exit status are one decision, so they are tested as one.
//
// The error is what a cron wrapper mails; the lines are what a person reads.
// Each non-zero case has to name the campaign and the next step on its own,
// because stderr may be the only stream that survives.
func TestCampaignOutcomeReportsAndExitsTogether(t *testing.T) {
	// Everything read: a report, and nothing to act on.
	lines, err := campaignOutcome(7, jobs.CampaignOutcome{OK: 3}, nil)
	if err != nil {
		t.Errorf("a campaign that read and upgraded everything exited non-zero: %v", err)
	}
	if len(lines) == 0 {
		t.Error("no report for a campaign that finished")
	}

	// An ordinary skip is the operator's own campaign deciding a device is out.
	if _, err := campaignOutcome(7, jobs.CampaignOutcome{OK: 2, Skipped: 1}, nil); err != nil {
		t.Errorf("an ordinary skip was treated as something to act on: %v", err)
	}

	// Devices nobody could read: report AND a non-zero that stands alone.
	lines, err = campaignOutcome(7, jobs.CampaignOutcome{OK: 1, Skipped: 199, Unread: 199}, nil)
	if err == nil {
		t.Fatal("199 routers nobody could read exited 0, telling a script the fleet is patched")
	}
	for _, want := range []string{"campaign 7", "199", "re-plan"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error omits %q, and a cron wrapper may mail nothing but this: %q", want, err)
		}
	}
	if len(lines) == 0 {
		t.Error("nothing was printed for a campaign that did finish")
	}

	// Devices left SHORT of the target: a different category from unread, with
	// its own count and its own place in the report.
	lines, err = campaignOutcome(7, jobs.CampaignOutcome{OK: 1, Skipped: 2, NotCovered: 2}, nil)
	if err == nil {
		t.Fatal("routers left short of a pinned target exited 0: they are unpatched and no resume " +
			"revisits them")
	}
	if !strings.Contains(err.Error(), "could not confirm are on the target") {
		t.Errorf("the error does not say what was left undone: %q", err)
	}
	if joined := strings.Join(lines, " | "); !strings.Contains(joined, "could not be confirmed on the target") {
		t.Errorf("the report does not mention them: %q", joined)
	}

	// Both at once: naming only the first hides the second from a wrapper that
	// keeps stderr and nothing else.
	_, err = campaignOutcome(7, jobs.CampaignOutcome{
		OK: 1, Skipped: 42, NotCovered: 2, Unread: 40}, nil)
	if err == nil {
		t.Fatal("a campaign short on two counts exited 0")
	}
	for _, want := range []string{"2 it could not confirm are on the target", "40 it could not read"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error omits %q, so one of the two fleets is invisible on stderr: %q",
				want, err)
		}
	}

	// A tally nobody could read has no counts, so there is no report — the
	// error carries everything, including the cause.
	cause := errors.New("database is locked")
	lines, err = campaignOutcome(7, jobs.CampaignOutcome{}, cause)
	if err == nil {
		t.Fatal("a tally nobody could read exited 0")
	}
	if len(lines) != 0 {
		t.Errorf("printed %q for a tally it could not read: counts nobody read are not a report", lines)
	}
	if !errors.Is(err, cause) {
		t.Errorf("the cause is not unwrappable, so a caller cannot tell a cancel from a lock: %v", err)
	}
	for _, want := range []string{"campaign 7", "campaign status 7"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error omits %q, and nothing else is printed on this path: %q", want, err)
		}
	}
}

// A run that could not record its finish still has a fleet to report on.
//
// Only that one error does. Every other failure stopped the rollout partway,
// and printing counts then describes a fleet the run never finished walking —
// the same confident-wrong-answer this command already refuses for a tally it
// could not read.
func TestOnlyAnUnrecordedFinishStillPrintsTheReport(t *testing.T) {
	if !campaignRunReports(nil) {
		t.Error("a clean run printed nothing")
	}
	// Wrapped, because the engine wraps it and callers up the chain wrap again.
	wrapped := fmt.Errorf("campaign 7 run: %w", jobs.ErrFinishNotRecorded)
	if !campaignRunReports(wrapped) {
		t.Error("an unrecorded finish suppressed the report: every device was dealt with, so the " +
			"counts are real and they are what the operator asked for")
	}
	for _, err := range []error{
		errors.New("campaign 7 frozen: device 3 failed"),
		fmt.Errorf("campaign 7 aborted"),
		jobs.ErrDeviceUnreachable,
		// The one that looks closest to a reportable finish and is not: the
		// finish failed AND a device result is missing, so a row sits in no
		// tally category and the counts would drop a router silently.
		fmt.Errorf("campaign 7: %w", jobs.ErrDeviceResultsUnconfirmed),
	} {
		if campaignRunReports(err) {
			t.Errorf("printed a per-device report after %v — the rollout stopped partway, so the "+
				"counts describe a fleet it never finished walking", err)
		}
	}
}
