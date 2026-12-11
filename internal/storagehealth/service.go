// Package storagehealth defines the optional remote storage-health contract.
// Persisted evidence is public; inspecting or monitoring storage requires Pro.
package storagehealth

import (
	"context"
	"github.com/BlackVS/gonetik/internal/notify"
	"github.com/BlackVS/gonetik/internal/storageformat"
	"time"
)

type Service interface {
	Inspect(context.Context, int64, int64) (storageformat.Inspection, error)
	Monitor(context.Context)
	Alerts(context.Context)
	MonitorOnce(context.Context, func(context.Context, int64, int64) (storageformat.Inspection, error), func(context.Context) error) (bool, error)
	DeliverAlert(context.Context, notify.Destination, time.Time) error
}
