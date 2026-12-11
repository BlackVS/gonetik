package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/jobs"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

// captureStdout runs f and returns what it printed. The campaign report goes
// out through fmt.Println rather than cobra's writer, so this is what a test
// has to do to see what an operator sees.
//
// Drained concurrently: a report longer than the pipe buffer would otherwise
// block the writer forever, because nothing reads until f returns. Swapping a
// process-global means this cannot be used under t.Parallel.
func captureStdout(t *testing.T, f func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	saved := os.Stdout
	os.Stdout = w
	defer func() {
		os.Stdout = saved
		w.Close()
		r.Close()
	}()
	f()
	os.Stdout = saved
	w.Close()
	return <-done
}

// A finished campaign whose devices are all recorded, so the tally is real.
func finishedCampaign(t *testing.T) (*jobs.Engine, int64) {
	t.Helper()
	return campaignWithDevices(t, domain.CDOK, "7.24.2", domain.CDOK, "7.24.2")
}

// campaignWithDevices builds a finished campaign pinned to 7.24.2 whose device
// rows are exactly as given, so a test can produce a real NotCovered count
// rather than assert on one it invented.
func campaignWithDevices(t *testing.T, states ...any) (*jobs.Engine, int64) {
	t.Helper()
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "gonetik.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()

	campID, err := st.CreateCampaign(ctx, domain.UpdateCampaign{
		Name: "c", TargetVersion: "7.24.2", BatchSize: 1, State: domain.CampaignRolling,
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < len(states); i += 2 {
		state := states[i].(domain.CampaignDeviceState)
		version := states[i+1].(string)
		devID, err := st.CreateDevice(ctx, domain.Device{
			Name: fmt.Sprintf("d%d", i), Address: "x",
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := st.AddCampaignDevice(ctx, domain.CampaignDevice{
			CampaignID: campID, DeviceID: devID, Wave: i / 2,
			State: domain.CDPending, ToVersion: "7.24.2",
		}); err != nil {
			t.Fatal(err)
		}
		if err := st.SetCampaignDevice(ctx, campID, devID, state, version, ""); err != nil {
			t.Fatal(err)
		}
	}
	// No dialer: nothing here runs a campaign, it only reports on one.
	return jobs.New(st, nil, nil, slog.New(slog.DiscardHandler), 1), campID
}

// The per-device report survives a finish the store did not record, and does
// not survive a rollout that stopped partway.
//
// This is the wiring, not the predicate. campaignRunReports is pinned by its
// own table test, and that test passed while `campaign resume` still dropped
// the report — the predicate was right and nothing called it.
func TestTheCampaignReportReachesStdoutOnAnUnrecordedFinish(t *testing.T) {
	ctx := context.Background()

	t.Run("a clean run reports", func(t *testing.T) {
		e, id := finishedCampaign(t)
		var err error
		out := captureStdout(t, func() { err = printCampaignRun(ctx, e, id, nil) })
		if err != nil {
			t.Errorf("a clean run returned %v", err)
		}
		if !strings.Contains(out, "upgraded") {
			t.Errorf("nothing useful on stdout for a clean run: %q", out)
		}
	})

	t.Run("an unrecorded finish still reports", func(t *testing.T) {
		e, id := finishedCampaign(t)
		runErr := fmt.Errorf("campaign %d: %w", id, jobs.ErrFinishNotRecorded)
		var got error
		out := captureStdout(t, func() { got = printCampaignRun(ctx, e, id, runErr) })
		if !errors.Is(got, jobs.ErrFinishNotRecorded) {
			t.Errorf("returned %v, want the unrecorded-finish error — the shell still has to know", got)
		}
		if !strings.Contains(out, "upgraded") {
			t.Errorf("the report was suppressed: every device was dealt with, so the counts are "+
				"real and they are what the operator ran the command for. stdout: %q", out)
		}
	})

	t.Run("a rollout that stopped partway does not report", func(t *testing.T) {
		e, id := finishedCampaign(t)
		runErr := errors.New("campaign frozen: device 3 failed")
		var got error
		out := captureStdout(t, func() { got = printCampaignRun(ctx, e, id, runErr) })
		if !errors.Is(got, runErr) {
			t.Errorf("returned %v, want the run's own error", got)
		}
		if out != "" {
			t.Errorf("printed a per-device report after the rollout stopped partway, which describes "+
				"a fleet the run never finished walking: %q", out)
		}
	})
}

// Every command the engine tells an operator to run must be one cobra actually
// accepts: right subcommand, right position, right arity, right flags.
//
// The engine writes those sentences and the CLI owns the command tree. Nothing
// connected the two, and a round of this PR shipped `gonetik campaign run <id>`
// — not a command at all, since `campaign` lives under `update`. Resolved with
// cobra's own Find/ParseFlags/ValidateArgs rather than a hand-rolled walk: a
// walk of my own writing accepted `gonetik update 7 campaign run --confirm`,
// which cobra resolves to `update` with three stray args and rejects.
func TestTheCommandsTheEngineTellsOperatorsToRunExist(t *testing.T) {
	cfgPath := ""

	for _, format := range []string{jobs.CmdCampaignRun, jobs.CmdCampaignStatus} {
		// A fresh tree per case: ParseFlags mutates flag state.
		root := updateCmd(&cfgPath)
		words := strings.Fields(fmt.Sprintf(format, 7))
		if len(words) < 2 || words[0] != "gonetik" || words[1] != root.Name() {
			t.Errorf("%q is not a `gonetik %s ...` command", format, root.Name())
			continue
		}
		cmd, rest, err := root.Find(words[2:])
		if err != nil {
			t.Errorf("%q does not resolve: %v", format, err)
			continue
		}
		if cmd.Run == nil && cmd.RunE == nil {
			t.Errorf("%q stops at %q, which is a command group and runs nothing", format, cmd.Name())
			continue
		}
		if err := cmd.ParseFlags(rest); err != nil {
			t.Errorf("%q: %v — the operator gets a usage error instead of the recovery the "+
				"message promised", format, err)
			continue
		}
		if err := cmd.ValidateArgs(cmd.Flags().Args()); err != nil {
			t.Errorf("%q: %v", format, err)
		}
	}
}

// An unrecorded finish must not swallow the remedy for routers the campaign
// left short.
//
// campaignOutcome's own rule is that stderr is sometimes the only copy an
// operator gets. Both reasons have to survive, and on ONE line: main prefixes
// only the first line of an error with "gonetik: ".
//
// (This test was deleted by accident in an earlier round of this PR and the
// suite stayed green, which is its own argument for keeping it.)
func TestAnUnrecordedFinishDoesNotSwallowTheLeftShortRemedy(t *testing.T) {
	ctx := context.Background()
	// One upgraded, one skipped on a DIFFERENT release line: that second row is
	// what makes NotCovered non-zero and gives campaignOutcome an error at all.
	e, id := campaignWithDevices(t,
		domain.CDOK, "7.24.2",
		domain.CDSkipped, "6.49.21")

	runErr := fmt.Errorf("campaign %d: %w", id, jobs.ErrFinishNotRecorded)
	var got error
	out := captureStdout(t, func() { got = printCampaignRun(ctx, e, id, runErr) })

	if !errors.Is(got, jobs.ErrFinishNotRecorded) {
		t.Errorf("the bookkeeping failure was dropped: %v", got)
	}
	if !strings.Contains(got.Error(), "could not confirm") {
		t.Errorf("the error does not mention the routers the campaign could not place, so a cron "+
			"wrapper that mails stderr hears about the bookkeeping and nothing about unpatched "+
			"devices: %v", got)
	}
	if strings.Contains(got.Error(), "\n") {
		t.Errorf("the two reasons are on separate lines; main prefixes only the first with "+
			"\"gonetik: \", so a filter keyed on that prefix drops the second: %q", got.Error())
	}
	if !strings.Contains(out, "upgraded") {
		t.Errorf("the counts did not reach stdout: %q", out)
	}
}
