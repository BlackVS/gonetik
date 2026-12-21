// Package jobs is Gonetik's execution engine: a durable SQLite-backed queue
// (job_runs), a worker pool with strict per-device serialization, and a cron
// scheduler that expands job definitions into per-device runs. Cron never
// executes work directly — everything flows through the queue, so a daemon
// restart never loses work.
package jobs

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/BlackVS/gonetik/internal/capability"
	"github.com/BlackVS/gonetik/internal/changeops"
	"github.com/BlackVS/gonetik/internal/externalcopy"
	"github.com/BlackVS/gonetik/internal/reporting"
	"github.com/BlackVS/gonetik/internal/storagehealth"
	"github.com/BlackVS/gonetik/internal/wireguardops"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/robfig/cron/v3"

	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/config"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/driver"
	"github.com/BlackVS/gonetik/internal/events"
	"github.com/BlackVS/gonetik/internal/notify"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

// Dialer opens driver sessions; satisfied by *fleet.Manager and faked in
// tests.
type Dialer interface {
	Dial(ctx context.Context, dev domain.Device) (driver.Session, error)
}

// ErrDeviceUnreachable marks an error that originated from failing to reach
// a device (an SSH dial failure), as opposed to a bad-input or storage
// problem. Engine methods wrap a dial failure with %w against this sentinel
// at the point it occurs, so it survives further fmt.Errorf("...: %w", err)
// wrapping up the call chain; callers (the REST API, in particular) can then
// use errors.Is to map it to a distinct HTTP status (502 Bad Gateway)
// instead of conflating it with client-input errors (400) or storage
// failures (500).
var ErrDeviceUnreachable = errors.New("device unreachable")

// ErrBadInput marks a failure caused by what the caller asked for, not by a
// device or the store. Same contract as ErrDeviceUnreachable: wrap with %w
// where the input is judged, and the REST API maps it to 400 with the reason
// instead of a 500 that blames storage for the caller's typo.
var ErrBadInput = errors.New("invalid input")

// TaskFunc executes one run. The returned output is stored on the run row.
type TaskFunc func(ctx context.Context, e *Engine, run domain.JobRun) (output string, err error)

// Retention is the data retention policy, enforced hourly.
type Retention struct {
	ChangedDays   int // keep snapshots that captured a change this long
	UnchangedDays int // keep no-change snapshots (first baselines) this long

	// BinaryDays ages out binary backups and their blobs; 0 disables binary
	// pruning. BinaryKeepLast newest per device always survive, and backups
	// still referenced by a change plan for rollback are never pruned.
	BinaryDays     int
	BinaryKeepLast int

	AuditDays int // age out audit entries; 0 disables audit pruning
}

// Engine wires the queue, scheduler, and workers together.
type Engine struct {
	Capabilities         capability.Set // frozen by the composition root before serving requests
	Store                *sqlite.Store
	Dialer               Dialer
	Notifier             notify.Notifier
	Logger               *slog.Logger
	Workers              int
	Retention            Retention
	Changes              changeops.Service     // nil without Home or Pro change orchestration
	WireGuard            wireguardops.Service  // nil without Home or Pro WireGuard workflows
	ExternalCopies       externalcopy.Service  // nil without the Pro copy worker
	StorageHealth        storagehealth.Service // nil without Pro storage health
	Reports              reporting.Service     // nil when report execution is not compiled
	NotificationAdapters notify.Registry       // immutable compiled delivery adapters
	BackupDestinations   []notify.Destination  // immutable while running; nil retains the legacy notifier
	BackupAlerts         bool                  // opt-in durable failure/recovery alerts for scheduled backups
	HostNotifications    *config.Notifications // immutable defaults; enables GUI runtime settings
	BackupOverdue        bool                  // opt-in calendar deadline monitoring

	// Blob and Box enable binary backup/restore; nil in config-only setups
	// and in unit tests that don't exercise binary backups.
	Blob *blob.Store
	Box  *secret.Box
	// DataDir enables bounded external-copy execution; automatic admission is
	// intentionally unavailable until the operator workflow is delivered.
	DataDir         string
	DoHPrivateHosts []string

	// Events, when set, receives state-transition notifications (runs,
	// campaigns, change plans, device status, snapshots) for live consumers
	// like the SSE endpoint. Optional: emission is nil-safe.
	Events *events.Hub

	tasks map[domain.JobKind]TaskFunc

	mu    sync.Mutex
	busy  map[int64]bool          // device ids with a run in flight
	renew map[int64]*leaseRenewal // the lease-renewal heartbeat per claimed device

	// schedules maps definition id -> its registered cron entry, maintained by
	// the reloadSchedules reconciler. schedMu serializes reconciler runs (cron
	// fires each job in its own goroutine).
	schedMu   sync.Mutex
	schedules map[int64]scheduleEntry

	// ownerID identifies this Engine instance (in practice: this process) in
	// the database device_locks table, so a lease it holds is distinguishable
	// from one held by a different gonetik invocation (the daemon vs. a CLI
	// command) against the same database.
	ownerID string

	wake chan struct{}
}

// New builds an engine with the built-in task set registered.
func New(st *sqlite.Store, d Dialer, n notify.Notifier, logger *slog.Logger, workers int) *Engine {
	if n == nil {
		n = notify.Nop{}
	}
	if workers < 1 {
		workers = 1
	}
	e := &Engine{
		Store:     st,
		Dialer:    d,
		Notifier:  n,
		Logger:    logger,
		Workers:   workers,
		Retention: Retention{ChangedDays: 365, UnchangedDays: 30},
		tasks:     map[domain.JobKind]TaskFunc{},
		busy:      map[int64]bool{},
		renew:     map[int64]*leaseRenewal{},
		schedules: map[int64]scheduleEntry{},
		ownerID:   newOwnerID(),
		wake:      make(chan struct{}, 1),
	}
	e.tasks[domain.JobConfigBackup] = configBackupTask
	e.tasks[domain.JobBinaryBackup] = binaryBackupTask
	e.tasks[domain.JobUpdateCheck] = updateCheckTask
	e.tasks[domain.JobFacts] = factsTask
	e.tasks[domain.JobConfigAudit] = configAuditTask
	e.registerForwarderTask()
	e.tasks[domain.JobSecurityCheck] = securityCheckTask
	e.tasks[domain.JobSecurityRefresh] = securityRefreshTask
	e.tasks[domain.JobReport] = reportTask
	return e
}

func newOwnerID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	host, _ := os.Hostname()
	return fmt.Sprintf("%s-%d-%s", host, os.Getpid(), hex.EncodeToString(b))
}

// taskTimeout returns the per-kind execution deadline.
func taskTimeout(kind domain.JobKind) time.Duration {
	switch kind {
	case domain.JobConfigBackup:
		return 3 * time.Minute
	case domain.JobBinaryBackup:
		return 5 * time.Minute
	case domain.JobUpdateCheck:
		return 2 * time.Minute
	case domain.JobFacts:
		return 1 * time.Minute
	case domain.JobConfigAudit:
		return 1 * time.Minute // offline: reads the stored snapshot, no dial
	case domain.JobSecurityCheck, domain.JobSecurityRefresh:
		return 12 * time.Minute // bounded shared public-feed refresh plus cached assessment
	default:
		return 5 * time.Minute
	}
}

// Enqueue queues one run and wakes the dispatcher.
func (e *Engine) Enqueue(ctx context.Context, kind domain.JobKind, deviceID, defID int64) (int64, bool, error) {
	if err := e.CheckJobCapability(kind); err != nil {
		return 0, false, err
	}
	id, added, err := e.Store.EnqueueRun(ctx, kind, deviceID, defID)
	e.poke()
	return id, added, err
}

func (e *Engine) EnqueueProtectedBackup(ctx context.Context, kind domain.JobKind, deviceID int64) (int64, bool, error) {
	id, added, err := e.Store.EnqueueProtectedBackup(ctx, kind, deviceID)
	e.poke()
	return id, added, err
}

// Run starts the dispatcher, workers, scheduler, and retention janitor, and
// blocks until ctx is cancelled.
func (e *Engine) Run(ctx context.Context) error {
	if n, err := e.Store.RequeueStaleExcept(ctx, e.unavailableJobKinds()); err != nil {
		return err
	} else if n > 0 {
		e.Logger.Warn("requeued runs interrupted by previous shutdown", "count", n)
	}
	// A change plan left mid-apply or mid-rollback by a crash has no routine
	// behind it, and both are states nothing else may transition out of — so
	// without this the plan is stranded forever, neither appliable nor
	// rollbackable. Land it on failed, which is the truth: the per-device rows
	// already record exactly how far the run got.
	if e.Changes != nil {
		if n, err := e.Store.RecoverInterruptedChangePlans(ctx); err != nil {
			return err
		} else if n > 0 {
			e.Logger.Warn("marked change plans interrupted by a crash as failed; their device rows show how far each got", "count", n)
		}
	}

	cr := cron.New()
	e.reloadSchedules(ctx, cr)
	cr.Schedule(cron.Every(scheduleReloadInterval), cron.FuncJob(func() { e.reloadSchedules(ctx, cr) }))
	cr.Schedule(cron.Every(time.Hour), cron.FuncJob(func() { e.prune(ctx) }))
	cr.Start()
	defer func() { <-cr.Stop().Done() }()
	if e.Box != nil {
		monitorCtx, stopMonitoring := context.WithCancel(ctx)
		monitorDone := make(chan struct{})
		go func() { defer close(monitorDone); e.runS3Monitoring(monitorCtx) }()
		defer func() { stopMonitoring(); <-monitorDone }()
		s3AlertsDone := make(chan struct{})
		go func() { defer close(s3AlertsDone); e.runS3Alerts(monitorCtx) }()
		defer func() { stopMonitoring(); <-s3AlertsDone }()
		cleanupDone := make(chan struct{})
		go func() { defer close(cleanupDone); e.runExternalCopyCleanup(monitorCtx) }()
		defer func() { stopMonitoring(); <-cleanupDone }()
	}
	if e.BackupAlerts || e.HostNotifications != nil {
		alertCtx, stopAlerts := context.WithCancel(ctx)
		alertDone := make(chan struct{})
		go func() { defer close(alertDone); e.runBackupAlerts(alertCtx) }()
		defer func() { stopAlerts(); <-alertDone }()
	}

	sem := make(chan struct{}, e.Workers)
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	e.poke() // drain anything already queued without waiting for the first tick

	var wg sync.WaitGroup
	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			return nil
		case <-tick.C:
		case <-e.wake:
		}
		runs, err := e.Store.QueuedRunsExcept(ctx, 4*e.Workers, e.unavailableJobKinds())
		if err != nil {
			if ctx.Err() != nil {
				wg.Wait()
				return nil
			}
			e.Logger.Error("queue poll", "error", err)
			continue
		}
		for _, run := range runs {
			if err := e.CheckJobCapability(run.Kind); err != nil {
				continue
			}
			// Take the worker slot BEFORE the device claim, not after: a claim
			// held while blocked here locks the device against everything else
			// (a CLI command, a REST call, another gonetik process) while no
			// job is actually running on it — and, because this loop is
			// sequential, stalls the dispatch of every other ready run behind
			// a device nobody is using.
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				wg.Wait()
				return nil
			}
			if run.Kind != domain.JobReport && run.Kind != domain.JobSecurityRefresh && !e.claimDeviceNow(ctx, run.DeviceID) {
				<-sem // one job per device at a time — never race a reboot, in this process or another
				continue
			}
			ok, err := e.Store.MarkRunning(ctx, run.ID)
			if err != nil || !ok {
				// Cancellation-immune: shutdown is the likeliest reason
				// MarkRunning failed, and releasing on the dead ctx would leave
				// the lease in the database — locking that device against the
				// restarted daemon (a fresh ownerID) for the full TTL.
				if run.Kind != domain.JobReport && run.Kind != domain.JobSecurityRefresh {
					e.releaseDeviceFull(context.WithoutCancel(ctx), run.DeviceID)
				}
				<-sem
				continue
			}
			// Mark the device claimed on the context passed into execute, so
			// the task's own Engine method calls (BackupDevice, BinaryBackup)
			// see it's already held by this same dispatch and don't try —
			// and fail, waiting out claimDeviceWaitTimeout on themselves — to
			// claim it a second time.
			runCtx := context.WithValue(ctx, deviceClaimKey{deviceID: run.DeviceID}, true)
			wg.Add(1)
			go func(run domain.JobRun) {
				defer wg.Done()
				defer func() {
					<-sem
					if run.Kind != domain.JobReport && run.Kind != domain.JobSecurityRefresh {
						e.releaseDeviceFull(context.WithoutCancel(ctx), run.DeviceID)
					}
					e.poke()
				}()
				e.execute(runCtx, run)
			}(run)
		}
	}
}

// maxTaskAttempts bounds how many times a queue-dispatched run executes in
// total; transient failures within the budget are re-queued with backoff.
// Direct Engine calls (CLI/REST synchronous operations) stay fail-fast —
// retry applies only to queue work. Vars, not consts, so tests can shrink.
var (
	maxTaskAttempts  = 3
	retryBackoffBase = time.Minute
)

// isTransientRunError reports whether a task failure is worth retrying: the
// device couldn't be reached, or the task ran out of time — both routinely
// self-heal (a rebooting router, a congested link). Bad input, storage, and
// driver errors are permanent and fail immediately.
func isTransientRunError(err error) bool {
	return errors.Is(err, ErrDeviceUnreachable) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, errSecurityDeliveryRetry)
}

// warnIfErr surfaces a failed best-effort store write. These record terminal
// state on paths that must not themselves fail the operation (the result row
// of an already-failed device, a run's finish record); losing one silently
// can leave a run or plan looking stuck until the next boot requeue, so the
// failure is at least visible in the log.
func (e *Engine) warnIfErr(err error, msg string, args ...any) {
	if err != nil {
		e.Logger.Warn(msg, append(args, "error", err)...)
	}
}

// emit publishes an engine event to live subscribers; nil-safe no-op when no
// hub is wired (CLI invocations, most tests).
func (e *Engine) emit(ev events.Event) { e.Events.Publish(ev) }

// setDeviceStatus records a reachability outcome and notifies subscribers —
// the one funnel for device up/unreachable transitions.
func (e *Engine) setDeviceStatus(ctx context.Context, deviceID int64, st domain.DeviceStatus) {
	e.warnIfErr(e.Store.SetDeviceStatus(ctx, deviceID, st), "record device status", "device", deviceID)
	e.emit(events.Event{Type: events.TypeDeviceStatus, DeviceID: deviceID, State: string(st)})
}

// setCampaignState / setCampaignDevice / setChangePlanState /
// setChangeDeviceResult are the write funnels for campaign and change-plan
// progress: one place to log a failed best-effort record write AND notify
// live subscribers, so no transition can be stored without being announced.

func (e *Engine) setCampaignState(ctx context.Context, campaignID int64, st domain.CampaignState) {
	e.warnIfErr(e.recordCampaignState(ctx, campaignID, st),
		"record campaign state", "campaign", campaignID, "state", st)
}

// recordCampaignState is setCampaignState for the one caller that must know
// whether the write landed. A state nobody recorded is not a state the next
// process can see: a freeze the store rejected leaves the campaign running as
// far as ResumeCampaign is concerned. Subscribers are told only on success,
// because an event for a write that failed is the same lie one level up.
func (e *Engine) recordCampaignState(ctx context.Context, campaignID int64, st domain.CampaignState) error {
	applied, err := e.Store.SetCampaignState(ctx, campaignID, st)
	if err != nil {
		return err
	}
	// A write the store declined is not a write. The statement refuses to move
	// an aborted campaign, so this is what an operator's abort landing in the
	// last moments of a run looks like from in here.
	if !applied {
		return fmt.Errorf("%w: campaign %d would not move to %s", ErrCampaignStateDeclined,
			campaignID, st)
	}
	e.emit(events.Event{Type: events.TypeCampaignState, CampaignID: campaignID, State: string(st)})
	return nil
}

func (e *Engine) setCampaignDevice(ctx context.Context, campaignID, deviceID int64, st domain.CampaignDeviceState, ver, emsg string) {
	e.warnIfErr(e.Store.SetCampaignDevice(ctx, campaignID, deviceID, st, ver, emsg),
		"record campaign device state", "campaign", campaignID, "device", deviceID, "state", st)
	e.emit(events.Event{Type: events.TypeCampaignDevice, CampaignID: campaignID, DeviceID: deviceID,
		State: string(st), Detail: emsg})
}

func (e *Engine) setChangePlanState(ctx context.Context, planID int64, st domain.ChangePlanState) {
	e.warnIfErr(e.Store.SetChangePlanState(ctx, planID, st),
		"record plan state", "plan", planID, "state", st)
	e.emit(events.Event{Type: events.TypeChangeState, PlanID: planID, State: string(st)})
}

func (e *Engine) setChangeDeviceResult(ctx context.Context, planID, deviceID int64, st domain.ChangeDeviceState, preSnap, preBackup int64, errMsg, warning string) {
	e.warnIfErr(e.Store.SetChangePlanDeviceResult(ctx, planID, deviceID, st, preSnap, preBackup, errMsg, warning),
		"record device result", "plan", planID, "device", deviceID)
	// A still-armed watchdog contradicts the state stored beside it — the
	// device will revert an "applied" change on its own — so subscribers hear
	// about it even when there is no error to report.
	detail := errMsg
	if detail == "" {
		detail = warning
	}
	e.emit(events.Event{Type: events.TypeChangeDevice, PlanID: planID, DeviceID: deviceID,
		State: string(st), Detail: detail})
}

func (e *Engine) execute(ctx context.Context, run domain.JobRun) {
	if err := e.CheckJobCapability(run.Kind); err != nil {
		e.Logger.Warn("job execution unavailable", "run", run.ID, "kind", run.Kind, "error", err)
		return
	}
	if run.Kind == domain.JobExternalCopy {
		e.executeExternalCopy(ctx, run)
		return
	}
	task, ok := e.tasks[run.Kind]
	if !ok {
		e.warnIfErr(e.Store.FinishRun(ctx, run.ID, domain.JobFailed, "", fmt.Sprintf("unknown job kind %q", run.Kind)),
			"record run failure", "run", run.ID)
		return
	}
	tctx, cancel := context.WithTimeout(ctx, taskTimeout(run.Kind))
	defer cancel()

	e.emit(events.Event{Type: events.TypeRunStarted, RunID: run.ID, DeviceID: run.DeviceID,
		State: string(domain.JobRunning), Detail: string(run.Kind)})
	start := time.Now()
	out, err := task(tctx, e, run)
	// The run's outcome is recorded even if ctx was cancelled mid-flight;
	// otherwise the row stays "running" and gets requeued at next boot.
	fctx, fcancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer fcancel()
	if err != nil {
		// Shutdown cut the run short — that is not the run's fault, and a
		// crash at the same moment would requeue it (RequeueStale at boot).
		// Failing it here would make the tidy stop the destructive one: a
		// nightly backup wave interrupted by `systemctl restart` would sit
		// failed until its next cron slot.
		if ctx.Err() != nil {
			e.Logger.Info("run interrupted by shutdown; requeued", "run", run.ID, "kind", run.Kind, "device", run.DeviceID)
			e.warnIfErr(e.Store.RequeueInterrupted(fctx, run.ID, "interrupted by shutdown; requeued"),
				"requeue interrupted run", "run", run.ID)
			e.emit(events.Event{Type: events.TypeRunFinished, RunID: run.ID, DeviceID: run.DeviceID,
				State: string(domain.JobQueued), Detail: "interrupted by shutdown; requeued"})
			return
		}
		// run.Attempt was read before MarkRunning's increment, so attempts
		// actually executed = run.Attempt + 1.
		attemptsDone := run.Attempt + 1
		if run.Kind != domain.JobReport && run.Kind != domain.JobSecurityRefresh && run.Kind != domain.JobDNSForwarders && ctx.Err() == nil && isTransientRunError(err) && attemptsDone < maxTaskAttempts {
			delay := min(retryBackoffBase<<(attemptsDone-1), 15*time.Minute)
			e.Logger.Info("run hit a transient error; retrying", "run", run.ID, "kind", run.Kind,
				"device", run.DeviceID, "attempt", attemptsDone, "retry_in", delay, "error", err)
			if rerr := e.Store.RequeueForRetry(fctx, run.ID, time.Now().Add(delay), err.Error()); rerr == nil {
				e.emit(events.Event{Type: events.TypeRunFinished, RunID: run.ID, DeviceID: run.DeviceID,
					State: string(domain.JobQueued), Detail: "requeued: " + err.Error()})
				return
			}
			// Requeue failed: fall through to a terminal failure record.
		}
		e.Logger.Warn("run failed", "run", run.ID, "kind", run.Kind, "device", run.DeviceID,
			"duration", time.Since(start).Round(time.Millisecond), "error", err)
		e.warnIfErr(e.finishBackupAware(fctx, run, domain.JobFailed, out, err),
			"record run failure", "run", run.ID)
		e.emit(events.Event{Type: events.TypeRunFinished, RunID: run.ID, DeviceID: run.DeviceID,
			State: string(domain.JobFailed), Detail: err.Error()})
		return
	}
	e.Logger.Info("run finished", "run", run.ID, "kind", run.Kind, "device", run.DeviceID,
		"duration", time.Since(start).Round(time.Millisecond))
	e.warnIfErr(e.finishBackupAware(fctx, run, domain.JobSucceeded, out, nil),
		"record run result", "run", run.ID)
	e.emit(events.Event{Type: events.TypeRunFinished, RunID: run.ID, DeviceID: run.DeviceID,
		State: string(domain.JobSucceeded)})
}

// scheduleReloadInterval is how often the scheduler reconciles registered
// cron entries against the job_definitions table, so a definition added,
// edited, enabled/disabled, or deleted by a CLI command (a separate process —
// the database is the only cross-process signal) takes effect without a
// daemon restart. A var so tests can shrink it.
var scheduleReloadInterval = time.Minute

// scheduleEntry tracks one definition's registered cron entry.
type scheduleEntry struct {
	entryID     cron.EntryID
	fingerprint string
}

// scheduleFingerprint captures everything about a definition that requires
// re-registering its cron entry when changed.
func scheduleFingerprint(def domain.JobDefinition) string {
	if def.Kind == domain.JobExternalCopy || def.Kind == domain.JobReport {
		return sqlite.JobDefinitionVersion(def)
	}
	sel, _ := json.Marshal(def.Targets)
	params, _ := json.Marshal(def.Params)
	return fmt.Sprintf("%s|%s|%s|%s|%t", def.Kind, def.CronExpr, sel, params, def.Enabled)
}

// reloadSchedules reconciles cron entries with the current definitions:
// removes entries for deleted/disabled/changed definitions, (re-)adds entries
// for new/changed enabled ones. An invalid cron expression is logged and
// skipped rather than failing the daemon.
func (e *Engine) reloadSchedules(ctx context.Context, cr *cron.Cron) {
	e.schedMu.Lock()
	defer e.schedMu.Unlock()

	defs, err := e.Store.ListJobDefs(ctx)
	if err != nil {
		if ctx.Err() == nil {
			e.Logger.Error("schedule reload: list definitions", "error", err)
		}
		return
	}
	current := map[int64]domain.JobDefinition{}
	for _, def := range defs {
		current[def.ID] = def
	}

	// Drop entries whose definition is gone, disabled, or changed.
	for id, ent := range e.schedules {
		def, exists := current[id]
		if exists && def.Enabled && e.CheckJobCapability(def.Kind) == nil && def.CronExpr != "" && scheduleFingerprint(def) == ent.fingerprint {
			continue
		}
		cr.Remove(ent.entryID)
		delete(e.schedules, id)
		if !exists {
			e.Logger.Info("job unscheduled (definition deleted)", "definition", id)
		}
	}

	// Register enabled definitions that aren't (or are no longer) registered.
	for _, def := range defs {
		if !def.Enabled || def.CronExpr == "" || e.CheckJobCapability(def.Kind) != nil {
			continue
		}
		if _, ok := e.schedules[def.ID]; ok {
			continue
		}
		def := def
		entryID, err := cr.AddFunc(def.CronExpr, func() { e.fire(ctx, def) })
		if err != nil {
			e.Logger.Error("job has an invalid cron expression; skipped",
				"job", def.Name, "cron", def.CronExpr, "error", err)
			continue
		}
		e.schedules[def.ID] = scheduleEntry{entryID: entryID, fingerprint: scheduleFingerprint(def)}
		e.Logger.Info("scheduled job", "job", def.Name, "kind", def.Kind, "cron", def.CronExpr)
	}
}

// fire expands a definition into per-device queued runs.
func (e *Engine) fire(ctx context.Context, def domain.JobDefinition) {
	if err := e.CheckJobCapability(def.Kind); err != nil {
		e.Logger.Warn("job admission unavailable", "definition", def.ID, "error", err)
		return
	}
	if def.Kind == domain.JobDNSForwarders {
		current, err := e.Store.JobDefByID(ctx, def.ID)
		if err != nil || !current.Enabled || sqlite.JobDefinitionVersion(current) != sqlite.JobDefinitionVersion(def) {
			return
		}
	}
	if def.Kind == domain.JobReport {
		if _, _, err := e.EnqueueReport(ctx, def, true); err != nil {
			e.Logger.Warn("report admission failed", "definition", def.ID, "error", err)
		}
		return
	}
	if def.Kind == domain.JobExternalCopy {
		// Cron callbacks can outlive an edit until the next schedule reload.
		current, err := e.Store.JobDefByID(ctx, def.ID)
		if err != nil || !current.Enabled || sqlite.JobDefinitionVersion(current) != sqlite.JobDefinitionVersion(def) {
			e.Logger.Debug("external copy callback skipped: definition unavailable, disabled or changed", "definition", def.ID)
			return
		}
		recipe, err := e.ExternalCopyRecipe(ctx, current)
		var result CopyAdmission
		if err == nil {
			result, err = e.RunExternalCopyDefinition(ctx, current.ID, sqlite.JobDefinitionVersion(current), recipe.Revision, true)
		} else {
			result.FailureReason = "invalid_recipe"
		}
		if err != nil || result.Rejected > 0 {
			e.Logger.Warn("scheduled external copy admission incomplete", "definition", def.ID, "reason", result.FailureReason, "queued", result.Queued, "existing", result.Existing, "rejected", result.Rejected)
		}
		return
	}
	ids, err := e.Store.ResolveTargets(ctx, def.Targets)
	if err != nil {
		e.Logger.Error("resolve targets", "job", def.Name, "error", err)
		return
	}
	for _, id := range ids {
		if _, _, err := e.Store.EnqueueRun(ctx, def.Kind, id, def.ID); err != nil {
			e.Logger.Error("enqueue", "job", def.Name, "device", id, "error", err)
		}
	}
	e.Logger.Info("job fired", "job", def.Name, "devices", len(ids))
	e.poke()
}

func (e *Engine) prune(ctx context.Context) {
	if !e.automaticMaintenanceAllowed(ctx) {
		return
	}
	if e.Blob != nil {
		e.drainBlobFiles(ctx, e.Store.PendingManualBlobDeletions)
	}
	selected, err := e.Store.GetRetentionSelection(ctx)
	if err != nil {
		e.Logger.Error("read retention selection", "error", err)
		return
	}
	if selected.Mode == "calendar" {
		result, err := e.Store.PruneCalendarRetention(ctx, selected.Revision)
		if err != nil {
			e.Logger.Error("calendar retention prune", "error", err)
			return
		}
		if result.Text > 0 || result.Binary > 0 {
			e.Logger.Info("calendar retention pruned backups", "revision", selected.Revision, "text", result.Text, "binary", result.Binary)
		}
		// Calendar rules replace legacy binary age settings. Intents remain durable
		// in config-only setups and are retried when a blob store is available.
		if e.Blob != nil {
			e.pruneBlobFiles(ctx)
		}
	} else {
		n, err := e.Store.PruneSnapshots(ctx,
			time.Now().AddDate(0, 0, -e.Retention.UnchangedDays),
			time.Now().AddDate(0, 0, -e.Retention.ChangedDays))
		if err != nil {
			e.Logger.Error("retention prune", "error", err)
			return
		}
		if n > 0 {
			e.Logger.Info("retention pruned snapshots", "count", n)
		}

		if e.Retention.BinaryDays > 0 && e.Blob != nil {
			victims, err := e.Store.PruneBinaryBackups(ctx,
				time.Now().AddDate(0, 0, -e.Retention.BinaryDays), e.Retention.BinaryKeepLast)
			if err != nil {
				e.Logger.Error("binary retention prune", "error", err)
			} else {
				if len(victims) > 0 {
					e.Logger.Info("retention pruned binary backups", "count", len(victims))
				}
			}
			e.pruneBlobFiles(ctx)
		}

	}

	if e.Retention.AuditDays > 0 {
		n, err := e.Store.PruneAudit(ctx, time.Now().AddDate(0, 0, -e.Retention.AuditDays))
		if err != nil {
			e.Logger.Error("audit retention prune", "error", err)
		} else if n > 0 {
			e.Logger.Info("retention pruned audit entries", "count", n)
		}
	}
}

// claimDevice claims id in this process's own memory only — fast, no I/O,
// used by the queue dispatcher's tight poll loop. See claimDeviceNow for the
// cross-process-aware version everything else should use.
func (e *Engine) claimDevice(id int64) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.busy[id] {
		return false
	}
	e.busy[id] = true
	return true
}

func (e *Engine) releaseDevice(id int64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.busy, id)
}

// deviceLockTTL bounds how long a device_locks row is honored before a
// different gonetik process may take it over — self-healing if the process
// holding it crashes without releasing. It does NOT bound how long an
// operation may run: a live claim renews its lease on a heartbeat (below),
// so only a process that stopped renewing — crashed or hung — loses the
// device. Firmware-upgrade campaigns and deadman-window waits legitimately
// run far past any fixed TTL.
const deviceLockTTL = 15 * time.Minute

// deviceLockRenewEvery is the lease-renewal heartbeat interval. Comfortably
// inside deviceLockTTL so a couple of missed renewals (storage hiccup) don't
// forfeit the lease mid-operation. A var so tests can shrink it.
var deviceLockRenewEvery = deviceLockTTL / 3

// claimDeviceWaitTimeout bounds how long claimDeviceWait polls for a device
// to free up before giving up on a routine operation. A var, not a const, so
// tests can shrink it rather than waiting out the real value.
var claimDeviceWaitTimeout = 30 * time.Second

// campaignClaimWaitTimeout is the campaign upgrade's (much longer) claim
// wait: a routine queue-dispatched job legitimately holds a device claim for
// its whole task budget (up to 5 minutes for a binary backup), and losing
// that race must not mark the device failed and freeze the entire rollout.
// Sized above the largest taskTimeout plus slack.
var campaignClaimWaitTimeout = 6 * time.Minute

// claimDeviceNow attempts to claim id immediately (no waiting): first
// in-process (so a second caller within this same engine fails fast without
// a database round trip), then cross-process via the device_locks lease —
// so a separate gonetik invocation (the daemon vs. a CLI command, or two
// CLI commands) against the same database is also serialized, not just
// concurrent callers within this one Engine. On success, callers must
// release with releaseDeviceFull, not the bare releaseDevice.
func (e *Engine) claimDeviceNow(ctx context.Context, id int64) bool {
	if !e.claimDevice(id) {
		return false
	}
	ok, err := e.Store.AcquireDeviceLock(ctx, id, e.ownerID, deviceLockTTL)
	if err != nil {
		// Fail closed: without the lease we cannot rule out another gonetik
		// process mid-restore or mid-upgrade on this device, and running
		// concurrently with one is worse than waiting out a storage hiccup —
		// callers poll (claimDeviceWait) or retry on the next dispatcher tick.
		if ctx.Err() == nil {
			e.Logger.Warn("device lock check failed; treating the device as busy", "device", id, "error", err)
		}
		e.releaseDevice(id)
		return false
	}
	if !ok {
		e.releaseDevice(id)
		return false
	}
	e.startLeaseRenewal(id)
	return true
}

// leaseRenewal is one claimed device's heartbeat: cancel stops it, done closes
// once the goroutine has actually returned. The release path waits on done —
// cancelling alone is not enough, because a renewal already inside
// AcquireDeviceLock would then commit *after* the release deleted the row,
// resurrecting a lease with no owner running and locking the device out of
// every other process for the full TTL.
type leaseRenewal struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// startLeaseRenewal keeps the device_locks lease alive for as long as the
// claim is held: without it, an operation that legitimately outlives the TTL
// (a firmware upgrade's double reboot, a deadman-window wait) would see its
// lease expire and another gonetik process dial the device mid-reboot — the
// exact race the lock exists to prevent. Stopped by releaseDeviceFull.
func (e *Engine) startLeaseRenewal(id int64) {
	hbCtx, cancel := context.WithCancel(context.Background())
	lr := &leaseRenewal{cancel: cancel, done: make(chan struct{})}
	e.mu.Lock()
	e.renew[id] = lr
	e.mu.Unlock()
	go func() {
		defer close(lr.done)
		t := time.NewTicker(deviceLockRenewEvery)
		defer t.Stop()
		for {
			select {
			case <-hbCtx.Done():
				return
			case <-t.C:
				if ok, err := e.Store.AcquireDeviceLock(hbCtx, id, e.ownerID, deviceLockTTL); err != nil {
					e.Logger.Warn("device lease renewal failed", "device", id, "error", err)
				} else if !ok {
					// Another owner took the lease over after ours expired
					// (e.g. the process was suspended past the TTL). Nothing
					// safe to do mid-operation but say so loudly.
					e.Logger.Error("device lease lost to another process mid-operation", "device", id)
				}
			}
		}
	}()
}

// releaseDeviceFull releases both the in-process claim and the cross-process
// database lease acquired by claimDeviceNow/claimDeviceWait, stopping the
// lease-renewal heartbeat first — and waiting for it to be gone before
// deleting the row, so no in-flight renewal can write the lease back after it.
func (e *Engine) releaseDeviceFull(ctx context.Context, id int64) {
	e.mu.Lock()
	lr, ok := e.renew[id]
	delete(e.renew, id)
	e.mu.Unlock()
	if ok {
		lr.cancel()
		<-lr.done
	}
	if err := e.Store.ReleaseDeviceLock(ctx, id, e.ownerID); err != nil {
		e.Logger.Warn("could not release device lock", "device", id, "error", err)
	}
	e.releaseDevice(id)
}

// claimDeviceWait claims id, waiting (polling) for it to free up if another
// operation already has it claimed — either within this process or, via the
// database lease, a different gonetik invocation entirely. Callers must
// release with releaseDeviceFull, but only if this returns true.
func (e *Engine) claimDeviceWait(ctx context.Context, id int64, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if e.claimDeviceNow(ctx, id) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		if !sleepCtx(ctx, 250*time.Millisecond) {
			return false
		}
	}
}

// deviceClaimKey marks, on a context, that a device is already claimed by an
// ancestor call in this same call chain — as opposed to a concurrent,
// unrelated caller, which claimDeviceWait must still serialize against.
type deviceClaimKey struct{ deviceID int64 }

// claimDeviceForOp claims id for the duration of one logical, device-touching
// operation. Every public Engine method that dials a device (BackupDevice,
// BinaryBackup, Restore, CheckDevice, AnalyzeWireGuard,
// EnrollWireGuardClient) calls this itself, so a device is claimed no matter
// how the method was reached — directly from the CLI, the REST API, MCP, or
// a queue-dispatched job — without needing every caller to remember to claim
// first.
//
// It is nesting-safe: if ctx already carries a claim for id (because an
// outer call — ApplyChange's or RunCampaign's per-device loop, or Restore's
// internal pre-restore BinaryBackup — already claimed it), this is a no-op
// that returns the same ctx and a no-op release, rather than blocking on a
// claim this same operation already holds.
//
// Returns the ctx to use for the rest of the operation (marked, so further
// nested calls see it), a release function to defer, and an error if a
// fresh claim couldn't be obtained in time.
func (e *Engine) claimDeviceForOp(ctx context.Context, id int64) (context.Context, func(), error) {
	return e.claimDeviceForOpWait(ctx, id, claimDeviceWaitTimeout)
}

// claimDeviceForOpWait is claimDeviceForOp with a caller-chosen wait budget —
// campaign upgrades wait out a routine job's full task budget rather than
// freezing the rollout over transient claim contention.
func (e *Engine) claimDeviceForOpWait(ctx context.Context, id int64, timeout time.Duration) (context.Context, func(), error) {
	if claimed, _ := ctx.Value(deviceClaimKey{deviceID: id}).(bool); claimed {
		return ctx, func() {}, nil
	}
	if !e.claimDeviceWait(ctx, id, timeout) {
		return ctx, nil, fmt.Errorf("device busy with another operation; timed out waiting for it to free up")
	}
	marked := context.WithValue(ctx, deviceClaimKey{deviceID: id}, true)
	return marked, func() { e.releaseDeviceFull(context.WithoutCancel(ctx), id) }, nil
}

func (e *Engine) poke() {
	select {
	case e.wake <- struct{}{}:
	default:
	}
}

// defParams returns a definition's params map for a run (empty for ad-hoc
// runs, or when the definition has since been deleted).
func (e *Engine) defParams(ctx context.Context, run domain.JobRun) map[string]string {
	if run.DefinitionID == 0 {
		return map[string]string{}
	}
	def, err := e.Store.JobDefByID(ctx, run.DefinitionID)
	if err != nil || def.Params == nil {
		return map[string]string{}
	}
	return def.Params
}
