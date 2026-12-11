// Package externalcopy defines the optional worker boundary. Persistent records
// and offline recovery remain available without an implementation.
package externalcopy

import (
	"context"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/events"
	"github.com/BlackVS/gonetik/internal/storageformat"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"log/slog"
)

type CopyRecipe struct {
	DestinationID, Revision int64
	DestinationName         string
	Kinds                   []string
	MinimumDays             int
}

type CopyAdmission struct {
	Queued, Existing, Rejected int
	FailureReason              string
}

type Service interface {
	EnqueueExternalCopy(context.Context, int64, int64, int64, []string, int) (int64, bool, error)
	ExternalCopyRecipe(context.Context, domain.JobDefinition) (CopyRecipe, error)
	RunExternalCopyDefinition(context.Context, int64, string, int64, bool) (CopyAdmission, error)
	Execute(context.Context, domain.JobRun)
	AbandonExternalCopy(context.Context, int64) (sqlite.ExternalCopy, error)
	Cleanup(context.Context)
	CleanupOnce(context.Context, int64) int64
}

// Runtime carries the existing engine's lease identity and device coordination.
// The worker must use them rather than create an independent device lease.
type Runtime struct {
	Store              *sqlite.Store
	Logger             *slog.Logger
	DataDir            func() string
	OwnerID            string
	Settings           func(context.Context, int64) (sqlite.S3DestinationRow, storageformat.Settings, error)
	Wake               func()
	Emit               func(events.Event)
	ClaimDevice        func(context.Context, int64) bool
	ReleaseDevice      func(context.Context, int64)
	MaintenanceAllowed func(context.Context) bool
}
