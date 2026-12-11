package jobs

import (
	"context"
	"errors"
	"github.com/BlackVS/gonetik/internal/capability"
	"github.com/BlackVS/gonetik/internal/config"
	"github.com/BlackVS/gonetik/internal/notify"
)

// NotificationDeliverySettings overlays durable suspension without rewriting
// stored credentials or alert preferences. It is used only by senders.
func (e *Engine) NotificationDeliverySettings(ctx context.Context) (config.Notifications, int64, error) {
	settings, rev, err := e.NotificationSettings(ctx)
	if err != nil {
		return settings, rev, err
	}
	states, err := e.Store.NotificationChannelStates(ctx)
	if err != nil {
		return settings, rev, err
	}
	var empty config.Notifications
	for _, state := range states {
		if state.Suspended {
			switch state.Channel {
			case "email":
				settings.Email = empty.Email
			case "telegram":
				settings.Telegram = empty.Telegram
			case "webhook":
				settings.WebhookURL = ""
			}
		}
	}
	return settings, rev, nil
}

// SuspendUnavailableNotifications is called by a confirmed conversion while
// old workers are stopped. It neither installs nor converts an edition.
func (e *Engine) SuspendUnavailableNotifications(ctx context.Context, actor string) error {
	for _, channel := range []string{"email", "telegram", "webhook"} {
		if !e.NotificationAdapters.Has(capability.ID("notify." + channel)) {
			if err := e.Store.SetNotificationChannelSuspended(ctx, channel, true, actor); err != nil {
				return err
			}
		}
	}
	return nil
}

func (e *Engine) ResumeNotificationChannel(ctx context.Context, channel, actor string) error {
	if err := e.NotificationAdapters.Require(capability.ID("notify." + channel)); err != nil {
		return err
	}
	settings, _, err := e.NotificationSettings(ctx)
	if err != nil {
		return err
	}
	// Validate the selected channel, not another suspended adapter's credentials.
	var selected config.Notifications
	switch channel {
	case "email":
		selected.Email = settings.Email
		if !selected.Email.Enabled {
			return errors.New("save and enable email before resuming")
		}
	case "telegram":
		selected.Telegram = settings.Telegram
		if !selected.Telegram.Enabled {
			return errors.New("save and enable Telegram before resuming")
		}
	case "webhook":
		selected.WebhookURL = settings.WebhookURL
		if selected.WebhookURL == "" {
			return errors.New("configure the webhook before resuming")
		}
	default:
		return errors.New("unknown notification channel")
	}
	destinations, err := e.NotificationAdapters.Destinations(selected)
	if err != nil {
		return err
	}
	if len(destinations) != 1 {
		return errors.New("notification destination unavailable")
	}
	return e.Store.SetNotificationChannelSuspended(ctx, channel, false, actor)
}

type generalNotifier struct{ engine *Engine }

func (n generalNotifier) Notify(ctx context.Context, event notify.Event) error {
	settings, _, err := n.engine.NotificationDeliverySettings(ctx)
	if err != nil {
		return err
	}
	settings.Email = config.Notifications{}.Email
	settings.Telegram = config.Notifications{}.Telegram
	destinations, err := n.engine.NotificationAdapters.Destinations(settings)
	if err != nil {
		return err
	}
	for _, dest := range destinations {
		if err := dest.Notifier.Notify(ctx, event); err != nil {
			return err
		}
	}
	return nil
}
func (e *Engine) GeneralNotifier() notify.Notifier { return generalNotifier{e} }
