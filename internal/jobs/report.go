package jobs

import (
	"context"
	"github.com/BlackVS/gonetik/internal/capability"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/events"
	"github.com/BlackVS/gonetik/internal/reporting"
	"github.com/BlackVS/gonetik/internal/securityview"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"time"
)

func (e *Engine) EnqueueReport(ctx context.Context, def domain.JobDefinition, scheduled bool) (int64, bool, error) {
	if e.Reports == nil {
		return 0, false, (capability.Set{}).Require(capability.ReportSchedule)
	}
	id, queued, err := e.Store.EnqueueReport(ctx, def.ID, sqlite.JobDefinitionVersion(def), scheduled)
	if queued {
		e.poke()
	} else if id > 0 && err != nil {
		e.emit(events.Event{Type: events.TypeRunFinished, RunID: id, State: string(domain.JobFailed), Detail: err.Error()})
	}
	return id, queued, err
}

func reportTask(ctx context.Context, e *Engine, run domain.JobRun) (string, error) {
	if e.Reports == nil {
		return "", (capability.Set{}).Require(capability.ReportSchedule)
	}
	return e.Reports.Run(ctx, run)
}

func (e *Engine) BuildFleetReport(ctx context.Context, intent sqlite.ReportIntent, at time.Time) (reporting.Document, error) {
	if e.Reports == nil {
		return reporting.Document{}, (capability.Set{}).Require(capability.PDF)
	}
	return e.Reports.Build(ctx, intent, at)
}

// RecordedSecurity exposes the common evidence contract to optional consumers.
func (e *Engine) RecordedSecurity(ctx context.Context, id int64) (securityview.DeviceSecurityReport, error) {
	result, err := e.DeviceSecurity(ctx, id)
	return securityview.DeviceSecurityReport(result), err
}
