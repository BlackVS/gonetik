package jobs

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/notify"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

func (e *Engine) finishBackupAware(ctx context.Context, run domain.JobRun, state domain.JobState, output string, cause error) error {
	message, reason := "", ""
	if cause != nil {
		message = cause.Error()
	}
	if errors.Is(cause, ErrDeviceUnreachable) {
		reason = "unreachable"
	} else if errors.Is(cause, context.DeadlineExceeded) {
		reason = "timeout"
	}
	if run.DefinitionID == 0 || (run.Kind != domain.JobConfigBackup && run.Kind != domain.JobBinaryBackup) {
		return e.Store.FinishRun(ctx, run.ID, state, output, message)
	}
	enabled := e.BackupAlerts
	if e.HostNotifications != nil {
		settings, _, err := e.NotificationSettings(ctx)
		if err != nil {
			e.Logger.Warn("notification settings unavailable while recording backup result")
			return e.Store.FinishRun(ctx, run.ID, state, output, message)
		}
		enabled = settings.BackupAlerts
	}
	if enabled {
		return e.Store.FinishBackupRun(ctx, run.ID, state, output, message, reason)
	}
	return e.Store.FinishRun(ctx, run.ID, state, output, message)
}

func (e *Engine) runBackupAlerts(ctx context.Context) {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	var checkedMinute time.Time
	for {
		at := time.Now()
		overdue := e.BackupOverdue
		if e.HostNotifications != nil {
			settings, _, err := e.NotificationSettings(ctx)
			overdue = err == nil && settings.BackupAlerts && settings.BackupOverdue
		}
		if overdue && !at.Truncate(time.Minute).Equal(checkedMinute) {
			checkedMinute = at.Truncate(time.Minute)
			if err := e.checkBackupOverdue(ctx, at); err != nil && ctx.Err() == nil {
				e.Logger.Warn("backup deadlines could not be checked", "error", err)
			}
		}
		if err := e.deliverBackupAlert(ctx, time.Now()); err != nil && ctx.Err() == nil {
			e.Logger.Warn("backup alert delivery state could not be recorded", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (e *Engine) deliverBackupAlert(ctx context.Context, at time.Time) error {
	started := time.Now()
	destinations := e.BackupDestinations
	if e.HostNotifications != nil {
		settings, _, err := e.NotificationDeliverySettings(ctx)
		if err != nil {
			return err
		}
		if !settings.BackupAlerts {
			return nil
		}
		destinations, err = e.NotificationAdapters.Destinations(settings)
		if err != nil {
			return err
		}
	}
	if destinations == nil {
		destinations = []notify.Destination{{ID: sqlite.BackupAlertWebhookDestination, Notifier: e.Notifier}}
	}
	if len(destinations) == 0 {
		return nil
	}
	ids := make([]string, len(destinations))
	for i, d := range destinations {
		if d.Notifier == nil {
			return errors.New("backup destination has no notifier")
		}
		ids[i] = d.ID
	}
	if err := e.Store.RouteBackupAlerts(ctx, ids); err != nil {
		return err
	}
	var result error
	for _, d := range destinations {
		if err := ctx.Err(); err != nil {
			return errors.Join(result, err)
		}
		result = errors.Join(result, e.deliverBackupDestination(ctx, d, at.Add(time.Since(started))))
	}
	return result
}

func (e *Engine) deliverBackupDestination(ctx context.Context, destination notify.Destination, at time.Time) error {
	a, err := e.Store.ClaimBackupAlertDelivery(ctx, destination.ID, e.ownerID, at)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	nctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	event := notify.Event{
		Type: a.Type, EventID: a.EventID, Device: a.Device, DeviceID: a.DeviceID,
		DefinitionID: a.DefinitionID, RunID: a.RunID, BackupType: a.BackupType,
		At: a.At, Summary: a.Reason, DueAt: a.DueAt,
	}
	if !a.LastSuccess.IsZero() {
		event.LastSuccess = &a.LastSuccess
	}
	err = destination.Notifier.Notify(nctx, event)
	cancel()
	// Do not persist or log the transport error: it can include a secret URL.
	if err != nil {
		e.Logger.Warn("backup alert delivery failed", "alert", a.ID, "destination", destination.ID, "attempt", a.Attempts)
	}
	fctx, finish := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer finish()
	result, retryAfter := backupDeliveryResult(err)
	return e.Store.CompleteBackupAlertResult(fctx, a, e.ownerID, result, retryAfter, time.Now())
}

func backupDeliveryResult(err error) (sqlite.BackupDeliveryResult, time.Duration) {
	if err == nil {
		return sqlite.BackupDeliverySent, 0
	}
	var telegram *notify.TelegramFailure
	if errors.As(err, &telegram) {
		switch telegram.Kind {
		case notify.TelegramPermanent:
			return sqlite.BackupDeliveryRejected, 0
		case notify.TelegramRateLimited:
			if telegram.RetryAfter > 0 && telegram.RetryAfter <= 24*time.Hour {
				return sqlite.BackupDeliveryRateLimited, telegram.RetryAfter
			}
			return sqlite.BackupDeliveryRateUnknown, 0
		}
	}
	if errors.Is(err, notify.ErrEmailAcceptanceUnknown) {
		return sqlite.BackupDeliveryAcceptanceUnknown, 0
	}
	return sqlite.BackupDeliveryRetry, 0
}

func (e *Engine) checkBackupOverdue(ctx context.Context, at time.Time) error {
	budgets := make(map[domain.JobKind]time.Duration)
	for _, kind := range []domain.JobKind{domain.JobConfigBackup, domain.JobBinaryBackup} {
		budget := time.Duration(maxTaskAttempts) * (taskTimeout(kind) + 2*time.Second)
		for attempt := 1; attempt < maxTaskAttempts; attempt++ {
			budget += min(retryBackoffBase<<(attempt-1), 15*time.Minute)
		}
		budgets[kind] = budget
	}
	// Three bounded copy attempts, the one/two-minute backoffs and dispatch ticks.
	budgets[domain.JobExternalCopy] = 3*45*time.Minute + 3*time.Minute + 6*time.Second
	return e.Store.ReconcileBackupOverdue(ctx, at, budgets, e.unavailableJobKinds()...)
}

// ClassifyDeliveryResult preserves the common durable retry and acceptance
// contract for optional notification consumers.
func ClassifyDeliveryResult(err error) (sqlite.BackupDeliveryResult, time.Duration) {
	return backupDeliveryResult(err)
}
