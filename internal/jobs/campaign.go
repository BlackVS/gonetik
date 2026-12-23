package jobs

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/driver"
	"github.com/BlackVS/gonetik/internal/rosver"
)

// PlanCampaign resolves a target selector into per-device slots: the canary
// group's members become wave 0; the remaining devices are split into waves
// of batchSize. It creates the campaign and its device rows in draft state.
func (e *Engine) PlanCampaign(ctx context.Context, c domain.UpdateCampaign, sel domain.TargetSelector) (int64, error) {
	if err := validateChannelTransition(c); err != nil {
		return 0, err
	}
	if c.FirmwareTarget != "" {
		if _, err := rosver.Parse(c.FirmwareTarget); err != nil || c.TargetVersion == "" || !c.UpgradeFirmware || c.Channel != "" {
			return 0, fmt.Errorf("firmware-only updates require valid firmware and RouterOS targets, firmware enabled, and no channel switch")
		}
	}
	// A target gonetik cannot parse compares against nothing, so every device
	// would be judged unrelated and skipped: a campaign that reports complete
	// having touched no router.
	if c.TargetVersion != "" {
		if _, err := rosver.Parse(c.TargetVersion); err != nil {
			return 0, fmt.Errorf("target version %q is not a RouterOS version: %w", c.TargetVersion, err)
		}
	}
	if c.BatchSize < 1 {
		c.BatchSize = 5
	}
	ids, err := e.Store.ResolveTargets(ctx, sel)
	if err != nil {
		return 0, err
	}
	if len(ids) == 0 {
		return 0, fmt.Errorf("campaign has no target devices")
	}
	if c.TransitionFromChannel != "" && len(ids) != 1 {
		return 0, fmt.Errorf("a confirmed channel transition requires exactly one device")
	}

	canary := map[int64]bool{}
	if c.CanaryGroupID != 0 {
		if canary, err = e.Store.GroupDeviceIDs(ctx, c.CanaryGroupID); err != nil {
			return 0, err
		}
	}

	campID, err := e.Store.CreateCampaign(ctx, c)
	if err != nil {
		return 0, err
	}

	// Wave 0 = canary members that are in the target set; the rest batched.
	var canaryIDs, rest []int64
	for _, id := range ids {
		if canary[id] {
			canaryIDs = append(canaryIDs, id)
		} else {
			rest = append(rest, id)
		}
	}
	// With no canary group, the first device is the implicit canary.
	if len(canaryIDs) == 0 && len(rest) > 0 {
		canaryIDs = rest[:1]
		rest = rest[1:]
	}

	add := func(id int64, wave int) error {
		dev, err := e.Store.GetDevice(ctx, id)
		if err != nil {
			return err
		}
		return e.Store.AddCampaignDevice(ctx, domain.CampaignDevice{
			CampaignID: campID, DeviceID: id, Wave: wave,
			State: domain.CDPending, FromVersion: dev.OSVersion, ToVersion: c.TargetVersion,
		})
	}
	for _, id := range canaryIDs {
		if err := add(id, 0); err != nil {
			return 0, err
		}
	}
	wave := 1
	for i := 0; i < len(rest); i += c.BatchSize {
		end := min(i+c.BatchSize, len(rest))
		for _, id := range rest[i:end] {
			if err := add(id, wave); err != nil {
				return 0, err
			}
		}
		wave++
	}
	return campID, nil
}

// RunCampaign drives a campaign to completion or freeze: canary wave first,
// then a soak + health gate, then the remaining waves in order. Any device
// failure freezes the campaign (state=paused) — the fleet is never rolled
// forward past a broken upgrade. Cancelling ctx (server shutdown, Ctrl-C)
// also freezes it, at the same safe points as an abort — never mid-install —
// so an interrupted campaign is always resumable, not stranded mid-state.
func (e *Engine) RunCampaign(ctx context.Context, campaignID int64) error {
	checkClaim, release, err := e.claimCampaign(ctx, campaignID)
	if err != nil {
		return err
	}
	defer release()
	ctx = context.WithValue(ctx, campaignClaimKey{}, checkClaim)
	return e.runCampaign(ctx, campaignID, checkClaim)
}

func (e *Engine) runCampaign(ctx context.Context, campaignID int64, checkClaim func() error) error {
	camp, err := e.Store.GetCampaign(ctx, campaignID)
	if err != nil {
		return err
	}
	if camp.State == domain.CampaignDone || camp.State == domain.CampaignAborted {
		return fmt.Errorf("campaign %d is %s", campaignID, camp.State)
	}
	devices, err := e.Store.CampaignDevices(ctx, campaignID)
	if err != nil {
		return err
	}

	// Group by wave, preserving order.
	waves := map[int][]domain.CampaignDevice{}
	var waveNums []int
	for _, cd := range devices {
		if _, seen := waves[cd.Wave]; !seen {
			waveNums = append(waveNums, cd.Wave)
		}
		waves[cd.Wave] = append(waves[cd.Wave], cd)
	}

	// freeze writes the paused state with a cancellation-immune context: it
	// runs precisely when ctx may already be cancelled (a graceful shutdown
	// signalling this run), and losing the write would strand the campaign in
	// canary/rolling/soak where ResumeCampaign refuses to pick it up.
	freeze := func(reason string) error {
		if err := checkClaim(); err != nil {
			if errors.Is(err, errCampaignClaimLost) {
				return err
			}
			e.Logger.Error("campaign stopped but could not be recorded as frozen", "campaign", campaignID, "reason", reason, "error", err)
			return fmt.Errorf("campaign %d stopped (%s) but progress could not be recorded because ownership cannot be verified: %w", campaignID, reason, err)
		}
		if err := e.recordCampaignState(context.WithoutCancel(ctx), campaignID, domain.CampaignPaused); err != nil {
			// The store refused the freeze, so the row still says rolling and
			// `campaign resume` will refuse it. Nothing here can fix that; the
			// operator has to be told, because the alternative is an error
			// that says "frozen" about a campaign that is not.
			e.Logger.Error("campaign stopped but could not be recorded as frozen",
				"campaign", campaignID, "reason", reason, "error", err)
			return fmt.Errorf("campaign %d stopped (%s) but could not be recorded as frozen, "+
				"so `campaign resume` will refuse it: %w", campaignID, reason, err)
		}
		e.Logger.Warn("campaign frozen", "campaign", campaignID, "reason", reason)
		return fmt.Errorf("campaign %d frozen: %s", campaignID, reason)
	}
	// interrupted freezes the campaign when the run's context is cancelled
	// (server shutdown, operator Ctrl-C): checked at the same safe points as
	// stopRequested, so a device mid-install is never abandoned, and the frozen
	// campaign resumes with `campaign resume`.
	interrupted := func() error {
		if err := ctx.Err(); err != nil {
			return freeze(fmt.Sprintf("run interrupted: %v (resume to continue)", err))
		}
		return nil
	}
	// stopRequested re-reads the campaign's state so an operator's
	// AbortCampaign — possibly from another process — stops this run
	// cooperatively: between devices and waves, never mid-install (a rebooting
	// router is never abandoned). A read it cannot trust freezes, which writes.
	stopRequested := func() error {
		c, err := e.Store.GetCampaign(ctx, campaignID)
		switch stopFromRead(c, err) {
		case stopAborted:
			return fmt.Errorf("campaign %d aborted", campaignID)
		case stopUnreadable:
			return freeze(fmt.Sprintf("could not read whether the campaign was aborted: %v", err))
		}
		return checkClaim()
	}

	// Devices already through (ok/skipped) are never touched again — a
	// resumed campaign continues where it stopped.
	todoByWave := map[int][]domain.CampaignDevice{}
	// What wave 0 proved, once it has run. Nil until then — which is exactly
	// right for wave 0's own devices, who answer to no earlier canary.
	var proof canaryProof
	remaining := 0
	for _, wave := range waveNums {
		for _, cd := range waves[wave] {
			if !campaignDeviceDone(cd) || campaignNeedsConfigRefresh(camp, cd) {
				todoByWave[wave] = append(todoByWave[wave], cd)
				remaining++
			}
		}
	}

	for _, wave := range waveNums {
		todo := todoByWave[wave]
		if err := checkClaim(); err != nil {
			return freeze(err.Error())
		}
		remaining -= len(todo)
		if len(todo) == 0 {
			// Wave finished in a previous run: no state churn, no re-soak.
			// The canary gate must still hold, though: a campaign frozen by
			// the post-soak health check has its canaries at ok, so a resume
			// would otherwise sail past the very gate that froze it. Re-verify
			// wave 0 health (reachability + version, no re-soak) before any
			// remaining wave rolls out.
			if wave == 0 && remaining > 0 {
				// The SAME evidence gate as a fresh run. Without it a resume
				// walked straight past a wave 0 frozen precisely because it
				// proved nothing: the canaries stay skipped (only failures are
				// reset), so `todo` is empty and the health check — which
				// ignores skipped devices — inspected nothing and returned nil.
				p, err := e.canaryEvidence(ctx, camp.ID, waves[0])
				if err != nil {
					return freeze(err.Error())
				}
				proof = p
				if err := e.healthCheckWave(ctx, camp.ID, waves[0]); err != nil {
					return freeze(fmt.Sprintf("canary health re-check on resume failed: %v", err))
				}
			}
			continue
		}
		if err := interrupted(); err != nil {
			return err
		}
		if err := stopRequested(); err != nil {
			return err
		}
		waveState := domain.CampaignRolling
		if wave == 0 {
			waveState = domain.CampaignCanary
		}
		for _, cd := range todo {
			if cd.FirmwareTarget != "" {
				// Keep verification resumable even if the process stops during
				// a router read, before the result can be recorded.
				waveState = domain.CampaignAwaitingReboot
				break
			}
		}
		e.setCampaignState(ctx, campaignID, waveState)
		e.Logger.Info("campaign wave starting", "campaign", campaignID, "wave", wave, "devices", len(todo))

		for _, cd := range todo {
			if err := interrupted(); err != nil {
				return err
			}
			if err := stopRequested(); err != nil {
				return err
			}
			if err := e.upgradeCampaignDeviceClaimed(ctx, camp, cd, proof); err != nil {
				if errors.Is(err, ErrAwaitingReboot) {
					if claimErr := checkClaim(); claimErr != nil {
						return claimErr
					}
					if saveErr := e.recordCampaignState(context.WithoutCancel(ctx), campaignID, domain.CampaignAwaitingReboot); saveErr != nil {
						return saveErr
					}
					return err
				}
				return freeze(fmt.Sprintf("device %d failed: %v", cd.DeviceID, err))
			}
		}

		// healthCheckWave ignores skipped devices, so a wave 0 that skipped
		// everything passes it having examined nothing. Freezing is resumable;
		// rolling the fleet forward on no evidence is not.
		if remaining > 0 || (wave == 0 && camp.SoakMinutes > 0) {
			if err := checkClaim(); err != nil {
				return freeze(err.Error())
			}
		}
		if wave == 0 && remaining > 0 {
			p, err := e.canaryEvidence(ctx, camp.ID, waves[0])
			if err != nil {
				return freeze(err.Error())
			}
			proof = p
		}

		// Soak + health gate after the canary wave only.
		if wave == 0 && camp.SoakMinutes > 0 {
			e.setCampaignState(ctx, campaignID, domain.CampaignSoak)
			e.Logger.Info("campaign soaking", "campaign", campaignID, "minutes", camp.SoakMinutes)
			select {
			case <-ctx.Done():
				// Freeze rather than bail: paused is resumable, soak is not.
				// The resume re-runs the canary health gate (without
				// re-soaking) before any further wave rolls.
				return freeze(fmt.Sprintf("run interrupted mid-soak: %v (resume to continue)", ctx.Err()))
			case <-time.After(time.Duration(camp.SoakMinutes) * time.Minute):
			}
			if err := stopRequested(); err != nil {
				return err
			}
			if err := e.healthCheckWave(ctx, camp.ID, waves[0]); err != nil {
				return freeze(fmt.Sprintf("canary soak health check failed: %v", err))
			}
		}
	}

	// Reported rather than warned about: a `done` that never landed leaves the
	// row saying the campaign is still running, and nothing else would say
	// otherwise. The report below still runs first — a failed state write is
	// when an operator most needs to know what happened to the fleet.
	// Cancellation-immune, for the reason freeze() is: a Ctrl-C or shutdown
	// arriving after the last device would otherwise lose the finish AND make
	// the report blame a store failure that never happened. Bounded, because
	// a daemon shutdown waits on this and the second use below is only a log.
	finishCtx, cancelFinish := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancelFinish()
	doneErr := checkClaim()
	if errors.Is(doneErr, errCampaignClaimLost) {
		return doneErr
	}
	if doneErr == nil {
		doneErr = e.recordCampaignState(finishCtx, campaignID, domain.CampaignDone)
	}
	if doneErr != nil {
		e.Logger.Error("campaign finished but could not be recorded as done",
			"campaign", campaignID, "error", doneErr)
	}

	rows, rowsRead := e.reportCampaignCompletion(finishCtx, campaignID, camp.TargetVersion)
	return completionError(campaignID, doneErr, rows, rowsRead)
}

// reportCampaignCompletion says what a finished campaign actually did, and
// hands back the rows it read so the caller can judge them without a second
// read. rowsRead is false when the rows could not be read at all — which is
// not the same as a campaign that skipped nothing.
//
// "complete" on its own is how a fleet stops being patched without anyone
// noticing: if a RouterOS release renamed the channel field, every device
// would skip, the campaign would finish, and the only trace would be a reason
// in a row nobody reads.
func (e *Engine) reportCampaignCompletion(ctx context.Context, campaignID int64, target string) ([]domain.CampaignDevice, bool) {
	rows, err := e.Store.CampaignDevices(ctx, campaignID)
	if err != nil {
		e.Logger.Warn("campaign complete, but its per-device results could not be read",
			"campaign", campaignID, "error", err)
		return nil, false
	}
	out := tallyRows(rows, target)
	e.Logger.Info("campaign complete", "campaign", campaignID,
		"upgraded", out.OK, "skipped", out.Skipped, "failed", out.Failed, "unread", out.Unread)
	if out.Skipped > 0 && out.OK == 0 {
		e.Logger.Warn("campaign upgraded nothing: every device was skipped",
			"campaign", campaignID, "skipped", out.Skipped)
	}
	// Independent of the above: one upgraded device is enough to make OK > 0,
	// so a fleet that was passed over would otherwise finish quietly.
	if out.NotCovered > 0 {
		e.Logger.Warn("campaign could not confirm some devices are on its target; a resume will not "+
			"revisit them — check them, or re-plan for their release line",
			"campaign", campaignID, "not_confirmed", out.NotCovered)
	}
	if out.Unread > 0 {
		e.Logger.Warn("campaign could not read some devices at all; they are unpatched and a resume "+
			"will not revisit them — re-plan a campaign for them once they can be read",
			"campaign", campaignID, "unread", out.Unread)
	}
	return rows, true
}

// campaignDeviceDone reports whether a run will leave this device alone. It is
// the rule the wave loop builds its todo list from: anything else is picked up
// again, dialled, and possibly installed and rebooted.
func campaignDeviceDone(cd domain.CampaignDevice) bool {
	return cd.State == domain.CDOK || cd.State == domain.CDSkipped
}

// The commands an operator is told to run when a campaign could not record its
// finish. One exported source, so cmd/gonetik can resolve them against the real
// command tree: these strings name a surface this package cannot see, and
// `run` without --confirm only previews.
const (
	CmdCampaignRun    = "gonetik update campaign run %d --confirm"
	CmdCampaignStatus = "gonetik update campaign status %d"
)

// ErrCampaignStateDeclined marks a state change the store refused rather than
// failed: the statement will not move an aborted campaign. It is a race the
// operator won, not a broken store, and it matters because the usual remedy —
// run the campaign again to record the finish — cannot work on a campaign
// RunCampaign's entry guard already refuses.
var ErrCampaignStateDeclined = errors.New("campaign state change declined")

// ErrFinishNotRecorded marks the one failure that is bookkeeping rather than
// fleet damage: every device result IS recorded and only the campaign's own
// `done` write did not land. The per-device counts are complete, so a caller
// that prints them still should.
var ErrFinishNotRecorded = errors.New("campaign finish not recorded")

// ErrDeviceResultsUnconfirmed marks the worse version: the `done` write failed
// AND at least one device's result is missing or unreadable. The counts are
// NOT complete — a device whose row is still mid-flight is counted in no
// category by tallyRows — so printing them states a total that silently drops
// a router. Distinct from ErrFinishNotRecorded precisely so a caller cannot
// treat the two the same.
var ErrDeviceResultsUnconfirmed = errors.New("campaign device results unconfirmed")

// completionError is what a run ends with once its devices are done: nil when
// `done` was recorded, and otherwise a message whose recovery advice is derived
// from the device rows rather than assumed.
//
// The assumption is the trap. Reaching the end of a run does NOT mean every row
// says a device is finished: the per-device writes are warn-only, so the same
// store failure that lost `done` can have lost a device's result too. That
// device is not ok or skipped, so a re-run picks it up, dials it, and on a
// chain that has moved may install and reboot it a second time — unattended.
// Telling an operator to re-run is safe only when the rows can be read and
// every one of them is final.
func completionError(campaignID int64, doneErr error, rows []domain.CampaignDevice, rowsRead bool) error {
	if doneErr == nil {
		return nil
	}
	// Two independent facts, and conflating them is what printed a total that
	// dropped a router. WHETHER every device result is recorded decides the
	// sentinel, because that is what tells a caller the counts may be printed
	// as a total. WHY the finish write failed decides the advice, because that
	// is what an operator can act on.
	unrecorded := !rowsRead
	for _, cd := range rows {
		if !campaignDeviceDone(cd) {
			unrecorded = true
			break
		}
	}
	sentinel := ErrFinishNotRecorded
	if unrecorded {
		sentinel = ErrDeviceResultsUnconfirmed
	}

	// A declined write means the campaign is aborted or gone, so no advice
	// about re-running applies in either row state — the entry guard refuses it.
	if errors.Is(doneErr, ErrCampaignStateDeclined) {
		completed := "The devices it completed ARE done"
		if unrecorded {
			completed = "At least one device's result was never recorded, so what it completed is " +
				"not fully known"
		}
		return fmt.Errorf("%w: campaign %d could not be marked done because it was aborted or "+
			"removed first. %s — `"+CmdCampaignStatus+"` shows the row. Re-running will not "+
			"record it: an aborted campaign is refused: %w",
			sentinel, campaignID, completed, campaignID, doneErr)
	}
	if unrecorded {
		return fmt.Errorf("%w: campaign %d finished but was not recorded as done, and its device "+
			"results could not all be confirmed — the same store failure can have lost a device's "+
			"result, and re-running would dial that device and may install and reboot it again. "+
			"Run `"+CmdCampaignStatus+"` before re-running: %w",
			sentinel, campaignID, campaignID, doneErr)
	}
	return fmt.Errorf("%w: campaign %d finished, but the write recording that failed, so its row "+
		"still shows the state it was running in — `"+CmdCampaignStatus+"` shows which, and "+
		"`campaign resume` will refuse it. Every device result WAS recorded, so re-running "+
		"touches no device: `"+CmdCampaignRun+"` records it: %w",
		sentinel, campaignID, campaignID, campaignID, doneErr)
}

// CampaignOutcome is how a campaign's devices ended up. Unread counts the
// skipped devices whose version gonetik never read, and is a subset of Skipped.
//
// They are counted apart because a device nobody could read is not one the
// campaign chose to pass over, and the "upgraded nothing" alarm cannot catch a
// fleet of them: one readable canary makes OK non-zero.
type CampaignOutcome struct {
	OK      int
	Skipped int // includes Unread and NotCovered
	Failed  int
	Unread  int
	// NotCovered counts skipped devices a PINNED campaign could not confirm are
	// on its target: another release line, a pre-release, a version it could
	// not parse, or a build ahead of the target on a different train. Some of
	// those are running something newer and some are unpatched — the point is
	// that gonetik cannot tell which, and without a count they read exactly
	// like devices that needed nothing. No resume revisits them.
	//
	// Needs a target to check against, so a campaign with no pin counts 0 here
	// however many devices it skipped. Roadmap U1 covers those.
	NotCovered int
}

// CampaignTally counts how a campaign's devices ended up, for the one line an
// operator actually reads. Exported because the CLI prints that line too.
//
// A read that failed returns the error, never zeroes: "0 upgraded, 0 skipped,
// 0 failed" is a confident and wrong claim about a fleet.
func (e *Engine) CampaignTally(ctx context.Context, campaignID int64) (CampaignOutcome, error) {
	rows, err := e.Store.CampaignDevices(ctx, campaignID)
	if err != nil {
		return CampaignOutcome{}, err
	}
	camp, err := e.Store.GetCampaign(ctx, campaignID)
	if err != nil {
		return CampaignOutcome{}, err
	}
	return tallyRows(rows, camp.TargetVersion), nil
}

// tallyRows is the count itself, separated so a caller holding the campaign
// spends no read on it. Only NotCovered needs the target; Unread and the
// upgraded/skipped/failed counts do not, and must not be lost with it.
func tallyRows(rows []domain.CampaignDevice, target string) CampaignOutcome {
	var out CampaignOutcome
	for _, cd := range rows {
		switch cd.State {
		case domain.CDOK:
			out.OK++
		case domain.CDSkipped:
			out.Skipped++
			// A skipped row with no version is one gonetik could not read.
			// Guaranteed by upgradeCampaignDevice: every other skip records
			// the version it read.
			if cd.ToVersion == "" {
				out.Unread++
				break
			}
			if target != "" && fitsTarget(cd.ToVersion, target) != atOrPastTarget {
				out.NotCovered++
			}
		case domain.CDFailed:
			out.Failed++
		}
	}
	return out
}

// AbortCampaign marks a campaign aborted. The abort is sticky and observed
// cooperatively by a running RunCampaign between devices and waves; a device
// already mid-install finishes (or fails) before the runner stops — a
// rebooting router is never abandoned half-upgraded.
func (e *Engine) AbortCampaign(ctx context.Context, campaignID int64) error {
	camp, err := e.Store.GetCampaign(ctx, campaignID)
	if err != nil {
		return err
	}
	ok, err := e.Store.AbortCampaign(ctx, campaignID)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("campaign %d is %s and cannot be aborted", campaignID, camp.State)
	}
	e.Logger.Warn("campaign aborted", "campaign", campaignID)
	return nil
}

// ResumeCampaign continues a frozen (paused) campaign: failed devices are
// reset to pending and the run picks up from the failed wave — devices
// already upgraded (ok/skipped) are not touched again, and a fully-finished
// canary wave is not re-soaked.
func (e *Engine) ResumeCampaign(ctx context.Context, campaignID int64) error {
	checkClaim, release, err := e.claimCampaign(ctx, campaignID)
	if err != nil {
		return err
	}
	defer release()
	ctx = context.WithValue(ctx, campaignClaimKey{}, checkClaim)
	camp, err := e.Store.GetCampaign(ctx, campaignID)
	if err != nil {
		return err
	}
	if camp.State != domain.CampaignPaused && camp.State != domain.CampaignAwaitingReboot {
		return fmt.Errorf("campaign %d is %s; only a paused or awaiting-reboot campaign can be resumed", campaignID, camp.State)
	}
	if err := checkClaim(); err != nil {
		return err
	}
	n, err := e.Store.ResetFailedCampaignDevices(ctx, campaignID)
	if err != nil {
		return err
	}
	e.Logger.Info("campaign resuming", "campaign", campaignID, "retrying", n)
	return e.runCampaign(ctx, campaignID, checkClaim)
}

// upgradeCampaignDeviceClaimed claims the device for the duration of the
// upgrade, so a queue-dispatched scheduled job, a CLI command, or another
// gonetik process entirely can't run concurrently with the pre-update
// backup / install / reboot sequence below.
func (e *Engine) upgradeCampaignDeviceClaimed(ctx context.Context, camp domain.UpdateCampaign, cd domain.CampaignDevice, proof canaryProof) error {
	devCtx, release, err := e.claimDeviceForOpWait(ctx, cd.DeviceID, campaignClaimWaitTimeout)
	if claimErr := checkCampaignClaim(ctx); claimErr != nil {
		if release != nil {
			release()
		}
		return claimErr
	}
	if err != nil {
		if !campaignDeviceDone(cd) {
			e.setCampaignDevice(context.WithoutCancel(ctx), camp.ID, cd.DeviceID, domain.CDFailed, "", err.Error())
		}
		return fmt.Errorf("device %d busy with another operation", cd.DeviceID)
	}
	defer release()
	if !campaignDeviceDone(cd) {
		if err := e.upgradeCampaignDevice(devCtx, camp, cd, proof); err != nil {
			return err
		}
	}
	return e.finishCampaignConfigRefresh(devCtx, camp, cd.DeviceID)
}

func (e *Engine) upgradeCampaignDevice(ctx context.Context, camp domain.UpdateCampaign, cd domain.CampaignDevice, proof canaryProof) error {
	if camp.TransitionFromChannel != "" || camp.TransitionFromVersion != "" {
		return e.transitionCampaignDevice(ctx, camp, cd)
	}
	dev, err := e.Store.GetDevice(ctx, cd.DeviceID)
	if err != nil {
		return err
	}
	if cd.FirmwareTarget != "" {
		return e.finishCampaignFirmware(ctx, camp, dev, cd.ToVersion)
	}
	// Written with a cancellation-immune context: the states that matter most
	// (failed, ok) are recorded on paths where ctx may already be cancelled —
	// an interrupt arriving mid-install must not lose what happened.
	set := func(state domain.CampaignDeviceState, ver, emsg string) {
		e.setCampaignDevice(context.WithoutCancel(ctx), camp.ID, cd.DeviceID, state, ver, emsg)
	}

	// Pre-update safety: a binary backup so a bad upgrade can be restored.
	set(domain.CDPreBackup, "", "")
	if _, err := e.BinaryBackup(ctx, dev, "pre_update"); err != nil {
		set(domain.CDFailed, "", "pre-update backup: "+err.Error())
		return fmt.Errorf("pre-update backup: %w", err)
	}
	if camp.FirmwareTarget != "" {
		sess, err := e.Dialer.Dial(ctx, dev)
		if err != nil {
			set(domain.CDFailed, "", err.Error())
			return err
		}
		facts, err := sess.Facts(ctx)
		sess.Close()
		if err == nil && !sameBuild(facts.OSVersion, camp.TargetVersion) {
			err = fmt.Errorf("RouterOS changed to %q since confirmation; expected %s", facts.OSVersion, camp.TargetVersion)
		}
		if err != nil {
			set(domain.CDFailed, facts.OSVersion, err.Error())
			return err
		}
		return e.finishCampaignFirmware(ctx, camp, dev, facts.OSVersion)
	}

	// awaitReturn is the only way back from a reboot, and there are two of them
	// (the install and the RouterBOOT activation). Nothing is recorded until the
	// device returns AND reports a version AND that version is what was
	// expected: an ok row with no version is permanent, proves nothing to the
	// evidence gate, and no resume revisits it.
	awaitReturn := func(stage, expect string) (driver.Facts, error) {
		facts, err := e.waitForReturn(ctx, dev, 6*time.Minute)
		if err != nil {
			set(domain.CDFailed, "", "did not return after the "+stage+": "+err.Error())
			return facts, err
		}
		_ = e.updateFacts(context.WithoutCancel(ctx), dev.ID, facts)
		if facts.OSVersion == "" {
			msg := "came back from the " + stage + " but reported no version, so gonetik cannot " +
				"confirm what it is running"
			set(domain.CDFailed, "", msg)
			return facts, fmt.Errorf("device %s: %s", dev.Name, msg)
		}
		if expect != "" && !sameBuild(facts.OSVersion, expect) {
			msg := fmt.Sprintf("came back from the %s on %s, expected %s", stage, facts.OSVersion, expect)
			set(domain.CDFailed, facts.OSVersion, msg)
			return facts, fmt.Errorf("device %s: %s", dev.Name, msg)
		}
		return facts, nil
	}

	set(domain.CDInstalling, "", "")
	sess, err := e.Dialer.Dial(ctx, dev)
	if err != nil {
		set(domain.CDFailed, "", err.Error())
		return fmt.Errorf("%w: %w", ErrDeviceUnreachable, err)
	}
	up, ok := sess.(driver.Updater)
	if !ok {
		sess.Close()
		set(domain.CDFailed, "", "driver has no updater")
		return fmt.Errorf("driver %q cannot update", dev.Driver)
	}
	// Confirm an update is actually available in the channel before rebooting.
	info, err := up.CheckUpdate(ctx, camp.Channel)
	if err != nil {
		sess.Close()
		set(domain.CDFailed, "", "check: "+err.Error())
		return err
	}
	// A device that reported no installed version was not read, and every
	// decision below is a claim about a version.
	//
	// The only condition that splits by wave. Wave 0 FAILS: the evidence gate
	// blocks on it and only failures are retried, so a skipped canary would
	// freeze the campaign on evidence no resume can improve. A later wave is
	// SKIPPED: a freeze there stops the fleet over one router whose every retry
	// reads the same nothing.
	//
	// EVERY skip after this point records a non-empty version — CampaignTally
	// reads an empty one as "gonetik could not read this device".
	if info.Installed == "" {
		sess.Close()
		const reason = "the device reported no installed version, so gonetik cannot tell whether it needs an update"
		if cd.Wave == 0 {
			msg := reason + " — fix the device and resume"
			set(domain.CDFailed, "", msg)
			return fmt.Errorf("device %s: %s", dev.Name, msg)
		}
		set(domain.CDSkipped, "", reason+" — it is out of THIS campaign; re-plan once it can be read")
		e.Logger.Warn("campaign could not read a device's installed version",
			"device", dev.Name, "wave", cd.Wave)
		return nil
	}
	// Refresh the fleet indicator even when a recovered campaign finds the
	// target already installed. It must not retain pre-reboot availability.
	if err := e.recordUpdate(context.WithoutCancel(ctx), dev.ID, info); err != nil {
		e.Logger.Warn("could not refresh device update availability", "device", dev.ID, "error", err)
	}
	if camp.TargetVersion != "" {
		switch fitsTarget(info.Installed, camp.TargetVersion) {
		case atOrPastTarget:
			sess.Close()
			if camp.UpgradeFirmware && sameBuild(info.Installed, camp.TargetVersion) {
				return e.finishCampaignFirmware(ctx, camp, dev, info.Installed)
			}
			set(domain.CDSkipped, info.Installed, "already at or past the pinned target")
			e.Logger.Info("campaign device already at the pinned target",
				"device", dev.Name, "version", info.Installed, "target", camp.TargetVersion)
			return nil
		case unrelatedToTarget:
			sess.Close()
			msg := fmt.Sprintf("runs %s, which is not on the same release line as the pinned %s, so "+
				"gonetik cannot tell whether it already carries that fix. This device is out of THIS "+
				"campaign — re-plan with a target from its own line to include it",
				info.Installed, camp.TargetVersion)
			set(domain.CDSkipped, info.Installed, msg)
			e.Logger.Warn("campaign device is on a different release line from the pinned target",
				"device", dev.Name, "version", info.Installed, "target", camp.TargetVersion)
			return nil
		}
	}
	// DownloadInstall installs whatever the channel offers *now*, and the
	// channel moves independently of the plan. Installing anything but the
	// campaign's pinned target is not a retryable mishap but a loop: the
	// device reboots onto the wrong version, the post-reboot verify fails the
	// wave, and every resume re-installs and reboots it again — so refuse
	// before touching the device, and leave it exactly as it was.
	if !info.Available {
		sess.Close()
		// Unpinned, a chain with nothing on offer means the device is current:
		// that is success. Pinned, it means this chain cannot reach the version
		// the operator asked for, which no retry changes.
		if camp.TargetVersion == "" {
			if camp.UpgradeFirmware {
				return e.finishCampaignFirmware(ctx, camp, dev, info.Installed)
			}
			set(domain.CDSkipped, info.Installed, "already current: the chain offers no newer release")
			e.Logger.Info("campaign device already current", "device", dev.Name, "version", info.Installed)
			return nil
		}
		msg := fmt.Sprintf("chain %q offers no update, so the pinned target %s cannot be reached "+
			"(installed %s) — re-plan the campaign against the current chain",
			info.Channel, camp.TargetVersion, info.Installed)
		set(domain.CDFailed, info.Installed, msg)
		return fmt.Errorf("device %s: %s", dev.Name, msg)
	}
	if camp.TargetVersion != "" && !sameBuild(info.Latest, camp.TargetVersion) {
		sess.Close()
		msg := fmt.Sprintf("chain %q now offers %s but the campaign pins %s — re-plan the campaign "+
			"against the current chain", info.Channel, info.Latest, camp.TargetVersion)
		set(domain.CDFailed, info.Installed, msg)
		return fmt.Errorf("device %s: %s", dev.Name, msg)
	}
	// A campaign that names NEITHER a target version NOR a chain says "install
	// whatever this device happens to offer", and the chain is the device's
	// own — so that sentence includes `testing` and `development`, which
	// MikroTik says do not belong in production. Unattended, on the path that
	// reboots routers.
	//
	// Naming either one is consent and is honoured: the pinned version is
	// checked exactly above, and a named chain is the operator choosing.
	if camp.TargetVersion == "" && camp.Channel == "" && !domain.ProductionChain(info.Channel) {
		sess.Close()
		// Two reasons, never conflated: one is a fact about the device, the
		// other is gonetik not knowing one. Declining to install blind is fair
		// either way; claiming to know why is not.
		var msg string
		if info.Channel == "" {
			msg = fmt.Sprintf("the device's release chain could not be read, so a campaign that pinned "+
				"neither a version nor a chain will not install %s blind. This device is out of THIS "+
				"campaign — re-plan with --target or --channel to include it", info.Latest)
		} else {
			msg = fmt.Sprintf("device is on the %q chain, which a campaign that pinned neither a version "+
				"nor a chain will not install from (offered: %s). This device is out of THIS campaign — "+
				"move it to stable/long-term, or re-plan with --target or --channel", info.Channel, info.Latest)
		}
		set(domain.CDSkipped, info.Installed, msg)
		e.Logger.Warn("campaign skipped a device rather than install from an unvetted chain",
			"device", dev.Name, "chain", info.Channel, "offered", info.Latest)
		return nil
	}
	// The canary wave proved a BUILD, not a blessing. On an unpinned campaign
	// the chain is per-device, so wave 0 upgrading cleanly on long-term says
	// nothing about the stable release this device is being offered — and
	// installing it would reboot a router onto a build no canary ever booted,
	// which is the whole reason a canary wave exists.
	if !proof.permits(info.Latest) {
		sess.Close()
		// Pinned, this is the operator's own build about to go onto a router no
		// canary booted — the case the canary exists for — so stop the rollout.
		// Unpinned, "current" is per-device: this router is simply offered
		// something its canary never saw, so it is out of THIS campaign and the
		// rest continues.
		if camp.TargetVersion != "" {
			msg := fmt.Sprintf("about to install the pinned %s, but the canary wave is running %s and "+
				"never booted it. Resuming re-reads the same rows and stops here again: re-plan with "+
				"a canary that is on %s, or will take it",
				info.Latest, strings.Join(proof.builds(), ", "), info.Latest)
			set(domain.CDFailed, info.Installed, msg)
			return fmt.Errorf("device %s: %s", dev.Name, msg)
		}
		msg := fmt.Sprintf("the canary wave proved %s, but this device's chain %q offers %s, which no "+
			"canary has booted. This device is out of THIS campaign — re-plan with --target %s to put "+
			"it behind the same canary, or give it a canary on its own chain",
			strings.Join(proof.builds(), ", "), info.Channel, info.Latest, info.Latest)
		set(domain.CDSkipped, info.Installed, msg)
		e.Logger.Warn("campaign skipped a device offered a build no canary proved",
			"device", dev.Name, "chain", info.Channel, "offered", info.Latest, "proved", proof.builds())
		return nil
	}
	e.Logger.Warn("campaign upgrading device — will reboot",
		"device", dev.Name, "from", info.Installed, "latest", info.Latest, "target", camp.TargetVersion)
	installErr := up.DownloadInstall(ctx)
	sess.Close()
	if installErr != nil {
		set(domain.CDFailed, "", "install: "+installErr.Error())
		return installErr
	}
	e.setDeviceStatus(context.WithoutCancel(ctx), dev.ID, domain.StatusUnreachable)

	set(domain.CDVerifying, "", "")
	// info.Latest is the build the check said would be installed; the pinned
	// gate above has already proven it equals the target.
	facts, err := awaitReturn("update reboot", info.Latest)
	if err != nil {
		return err
	}
	if err := e.recordUpdate(context.WithoutCancel(ctx), dev.ID, driver.UpdateInfo{
		Installed: facts.OSVersion, Latest: info.Latest,
		FirmwareCurrent: facts.FirmwareCurrent, FirmwareUpgrade: facts.FirmwareUpgrade, FirmwareUnsupported: facts.FirmwareUnsupported,
	}); err != nil {
		e.Logger.Warn("could not refresh device update availability", "device", dev.ID, "error", err)
	}

	// Optional RouterBOOT upgrade after a verified OS update: stage the
	// firmware, reboot again to activate it, and verify the device returns on
	// the same OS version. A failure freezes the campaign like any other.
	if camp.UpgradeFirmware {
		return e.finishCampaignFirmware(ctx, camp, dev, facts.OSVersion)
	}

	set(domain.CDOK, facts.OSVersion, "")
	e.Logger.Info("campaign device upgraded", "device", dev.Name, "version", facts.OSVersion)
	return nil
}

// healthCheckWave re-verifies every device in a wave is reachable and still on
// the build its own row records it coming back on.
func (e *Engine) healthCheckWave(ctx context.Context, campID int64, wave []domain.CampaignDevice) error {
	// The persisted row is the truth; the caller's slice is a snapshot taken
	// before the wave ran, so it is used for membership only.
	inWave := map[int64]bool{}
	for _, cd := range wave {
		inWave[cd.DeviceID] = true
	}
	rows, err := e.Store.CampaignDevices(ctx, campID)
	if err != nil {
		return fmt.Errorf("could not read the canary wave's results: %v", err)
	}
	examined := 0
	for _, cd := range rows {
		if !inWave[cd.DeviceID] || cd.State == domain.CDSkipped {
			continue
		}
		examined++
		dev, err := e.Store.GetDevice(ctx, cd.DeviceID)
		if err != nil {
			return err
		}
		// The campaign's own claim budget, not the routine 30s one: a
		// queue-dispatched job may legitimately hold this device for its whole
		// task budget, and losing that race at the health gate would fail the
		// device and freeze the entire rollout — the exact outcome
		// campaignClaimWaitTimeout exists to prevent (it is already used on the
		// upgrade path).
		devCtx, release, err := e.claimDeviceForOpWait(ctx, cd.DeviceID, campaignClaimWaitTimeout)
		if err != nil {
			return fmt.Errorf("%s: %w", dev.Name, err)
		}
		facts, err := func() (driver.Facts, error) {
			defer release()
			if err := checkCampaignClaim(devCtx); err != nil {
				return driver.Facts{}, err
			}
			sess, err := e.Dialer.Dial(devCtx, dev)
			if err != nil {
				return driver.Facts{}, fmt.Errorf("%w: %w", ErrDeviceUnreachable, err)
			}
			defer sess.Close()
			return sess.Facts(devCtx)
		}()
		if err != nil {
			return fmt.Errorf("%s unreachable/facts after soak: %w", dev.Name, err)
		}
		// The row records the build this device came back on; the soak checks
		// it is still there. A pinned campaign cannot disagree: the install
		// path refuses to write CDOK on any other version.
		if cd.ToVersion != "" && !sameBuild(facts.OSVersion, cd.ToVersion) {
			return fmt.Errorf("%s drifted to %s after soak, expected %s — resuming re-checks the same "+
				"version and freezes again, so put it back on %s or abort and re-plan",
				dev.Name, facts.OSVersion, cd.ToVersion, cd.ToVersion)
		}
	}
	// This gate inspects devices that UPGRADED, so a wave of nothing but skips
	// passes it having looked at no device at all. That is allowed — the
	// evidence gate has already established that a canary is RUNNING the build
	// — but a health check that examined nothing must not read like one that
	// passed.
	if examined == 0 && len(wave) > 0 {
		e.Logger.Warn("canary health check inspected no device: every canary was skipped, so the wave's "+
			"evidence is devices already running the build rather than an upgrade anyone watched",
			"campaign", campID, "canaries", len(wave))
	}
	return nil
}

// sameBuild reports whether two version strings name the same build.
//
// RouterOS spells one build more than one way — "7.24" and "7.24.0" — and the
// chain, /system/resource, the operator's --target and a row written weeks ago
// need not agree on which. Every gate that asks "is this that build" must ask
// through here, or one of them refuses what another accepted.
func sameBuild(a, b string) bool {
	if a == b {
		return true
	}
	av, aerr := rosver.Parse(a)
	bv, berr := rosver.Parse(b)
	return aerr == nil && berr == nil && rosver.Compare(av, bv) == 0
}

// targetFit is how a device stands relative to a pinned target.
type targetFit int

const (
	// behindTarget: the device needs the update. The ordinary case.
	behindTarget targetFit = iota
	// atOrPastTarget: it is on that build or a later one from the same line, so
	// this campaign has nothing to do to it.
	atOrPastTarget
	// unrelatedToTarget: gonetik cannot say either way. A different release
	// line, a pre-release, or a version it cannot parse.
	unrelatedToTarget
)

// fitsTarget places a device against a pinned target.
//
// The third answer is the point. MikroTik ships one fix per release line
// (6.49.21 and 7.20 for one advisory), so a device AHEAD on another line is
// neither covered nor behind — gonetik cannot tell, and both two-way answers
// are harmful: calling it covered leaves a vulnerable router skipped and never
// revisited, and calling it behind fails it, which stops the rollout for every
// other device over one that was never in this release line.
//
// Pre-releases are unrelated for the same reason: 7.25beta3 can branch before a
// fix that landed in 7.24.2.
//
// BEHIND is answered plainly whatever line it is on: the device does not have
// the build. Whether the chain can deliver it is the caller's question, not
// this one's.
func fitsTarget(installed, target string) targetFit {
	if sameBuild(installed, target) {
		return atOrPastTarget
	}
	iv, ierr := rosver.Parse(installed)
	tv, terr := rosver.Parse(target)
	if ierr != nil || terr != nil || iv.Major != tv.Major {
		return unrelatedToTarget
	}
	// BEHIND is unambiguous: the device does not have the build, whatever line
	// or pre-release either side is on, and the chain decides whether it can
	// deliver it. An operator who pins a pre-release is asking for it.
	if rosver.Compare(iv, tv) < 0 {
		return behindTarget
	}
	// AHEAD is the claim that needs care, because it ends the device's
	// participation. It only holds on the same train between finals: across
	// trains a higher number proves nothing — 7.25 can be cut before a backport
	// lands in 7.24.2 — and a pre-release can branch before the fix entirely.
	if iv.Pre != "" || tv.Pre != "" || iv.Train() != tv.Train() {
		return unrelatedToTarget
	}
	return atOrPastTarget
}

// campaignStop is what a read of the campaign says about continuing.
type campaignStop int

const (
	keepGoing campaignStop = iota
	stopAborted
	// stopUnreadable: the campaign could not be read, so whether the operator
	// aborted is unknown. Unknown is not permission — answering "not aborted"
	// on a failed read turns a stop control into consent, on the path that
	// reboots routers. Freezing normally costs one `campaign resume` — though
	// on this path the store that failed the read may refuse the freeze too,
	// which the operator is told about rather than left to discover.
	stopUnreadable
)

func stopFromRead(c domain.UpdateCampaign, err error) campaignStop {
	if err != nil {
		return stopUnreadable
	}
	if c.State == domain.CampaignAborted {
		return stopAborted
	}
	return keepGoing
}

// canaryProof is the set of builds the canary wave actually proved: the
// versions a wave 0 device is VERIFIED to be running, having either upgraded
// onto one or been left sitting on one.
//
// A nil proof means the campaign has no canary wave to judge, and so
// constrains nothing. An empty (non-nil) proof means wave 0 ran and proved
// nothing, which freezes the campaign.
type canaryProof map[string]bool

// permits reports whether a build the fleet is about to take is one a canary
// is running.
//
// "The canary succeeded" is not the question. The canary succeeded at ITS
// build, and on an unpinned campaign each device is offered whatever its own
// chain holds — a canary on long-term proves nothing about the stable release
// a later wave would install. The build is what has to match, not the outcome.
func (p canaryProof) permits(version string) bool {
	if p == nil {
		return true // no canary wave to answer to
	}
	if p[version] {
		return true
	}
	// A row written earlier may spell the same build differently from the way
	// the chain offers it now.
	for proved := range p {
		if sameBuild(proved, version) {
			return true
		}
	}
	return false
}

// builds lists the proved versions, sorted so an operator reading two error
// messages sees them in the same order both times.
func (p canaryProof) builds() []string {
	out := make([]string, 0, len(p))
	for v := range p {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// canaryEvidence reads back what the canary wave proved.
//
// The empty case is a backstop rather than an expected outcome: every terminal
// wave-0 row carries a version, because a device gonetik could not read fails
// in wave 0 and a failure stops the run before this gate.
//
// It judges the PERSISTED rows rather than what this run happened to do, so a
// fresh run and a resume ask exactly the same question: an earlier run's
// upgraded canary still counts, and a wave frozen for proving nothing does not
// quietly become acceptable by being resumed.
func (e *Engine) canaryEvidence(ctx context.Context, campID int64, wave []domain.CampaignDevice) (canaryProof, error) {
	if len(wave) == 0 {
		return nil, nil // no canary wave to judge
	}
	inWave := map[int64]bool{}
	for _, cd := range wave {
		inWave[cd.DeviceID] = true
	}
	rows, err := e.Store.CampaignDevices(ctx, campID)
	if err != nil {
		return nil, fmt.Errorf("could not read the canary wave's results: %v", err)
	}
	proof := canaryProof{}
	for _, cd := range rows {
		if !inWave[cd.DeviceID] {
			continue
		}
		if v, ok := campaignDeviceProvesTheBuild(cd); ok {
			proof[v] = true
		}
	}
	if len(proof) == 0 {
		return nil, fmt.Errorf("no device in the canary wave is verified to be running any build, so " +
			"nothing proved this campaign boots. A run cannot normally produce this — every canary " +
			"either upgrades, is skipped on a version gonetik read, or fails — so inspect the " +
			"campaign's device rows rather than resuming, and re-plan if they cannot be explained")
	}
	return proof, nil
}

// campaignDeviceProvesTheBuild reports which build a finished device row is
// evidence for, if any.
//
// An install that came back on a version proves that version. So does a device
// left skipped: it is sitting on the build recorded against it, running. What
// proves nothing is a row for a device that was never successfully contacted —
// a failure, or a pending row whose ToVersion the planner seeded from the
// campaign's target before anything touched the device.
func campaignDeviceProvesTheBuild(cd domain.CampaignDevice) (string, bool) {
	if cd.ToVersion == "" {
		return "", false
	}
	switch cd.State {
	case domain.CDOK, domain.CDSkipped:
		return cd.ToVersion, true
	}
	return "", false
}
