package jobs

import (
	"context"
	"github.com/BlackVS/gonetik/internal/capability"
	"time"

	"github.com/BlackVS/gonetik/internal/notify"
)

// S3NotificationDestinations deliberately excludes the legacy webhook and the
// independent scheduled-backup switch. Native channel enablement still applies.
func (e *Engine) S3NotificationDestinations(ctx context.Context) ([]notify.Destination, int64, error) {
	settings, revision, err := e.NotificationDeliverySettings(ctx)
	if err != nil {
		return nil, revision, err
	}
	settings.WebhookURL = ""
	destinations, err := e.NotificationAdapters.Destinations(settings)
	return destinations, revision, err
}

func (e *Engine) runS3Alerts(ctx context.Context) {
	if e.StorageHealth != nil {
		e.StorageHealth.Alerts(ctx)
	}
}

func (e *Engine) deliverS3Alert(ctx context.Context, destination notify.Destination, at time.Time) error {
	if e.StorageHealth == nil {
		return (capability.Set{}).Require(capability.S3)
	}
	return e.StorageHealth.DeliverAlert(ctx, destination, at)
}
