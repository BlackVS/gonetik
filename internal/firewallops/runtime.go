// Package firewallops defines the core resources needed by the optional policy module.
package firewallops

import (
	"context"
	"github.com/BlackVS/gonetik/internal/backupops"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"log/slog"
)

type Runtime struct {
	Store                   *sqlite.Store
	Logger                  *slog.Logger
	Require                 func() error
	BackupDevice            func(context.Context, domain.Device, bool, domain.SnapshotReason, int64) (backupops.BackupResult, error)
	LatestCanonicalSnapshot func(context.Context, int64) (string, domain.ConfigSnapshot, error)
}
