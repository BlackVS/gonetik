package jobs

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/BlackVS/gonetik/internal/config"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/storageformat"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

// NotificationSettings resolves GUI settings over the immutable host defaults.
// The host webhook is kept outside the GUI-owned settings.
func (e *Engine) NotificationSettings(ctx context.Context) (config.Notifications, int64, error) {
	var settings config.Notifications
	if e.HostNotifications != nil {
		settings = *e.HostNotifications
	}
	revision, sealed, err := e.Store.NotificationSettings(ctx)
	if err != nil || revision == 0 {
		return settings, revision, err
	}
	if e.Box == nil {
		return settings, revision, errors.New("notification encryption is unavailable")
	}
	body, err := e.Box.Open(sealed, secret.NotificationSettingsAAD())
	if err != nil {
		return settings, revision, errors.New("could not decrypt notification settings")
	}
	webhook := settings.WebhookURL
	settings = config.Notifications{} // Saved GUI settings fully replace host defaults.
	if err = json.Unmarshal(body, &settings); err != nil {
		return settings, revision, errors.New("could not read notification settings")
	}
	settings.WebhookURL = webhook
	return settings, revision, nil
}

func rotateNotificationSettings(ctx context.Context, st *sqlite.Store, oldBox, newBox *secret.Box) error {
	revision, sealed, err := st.NotificationSettings(ctx)
	if err != nil || revision == 0 {
		return err
	}
	next, done, err := reseal(oldBox, newBox, sealed, secret.NotificationSettingsAAD())
	if err != nil || done {
		return err
	}
	return st.ResealNotificationSettings(ctx, sealed, next)
}

func (e *Engine) SaveNotificationSettings(ctx context.Context, settings config.Notifications, revision int64, actor string) error {
	if e.Box == nil {
		return errors.New("notification encryption is unavailable")
	}
	current, _, err := e.NotificationSettings(ctx)
	if err != nil {
		return err
	}
	if err = e.NotificationAdapters.CheckChanges(current, settings); err != nil {
		return err
	}
	destinations, err := e.NotificationAdapters.Destinations(settings)
	if err != nil {
		return err
	}
	enablingAlerts := (settings.BackupAlerts && !current.BackupAlerts) || (settings.SecurityAlerts && !current.SecurityAlerts)
	if enablingAlerts && len(destinations) == 0 {
		return errors.New("enable an available email or Telegram destination before enabling alerts")
	}
	settings.WebhookURL = ""
	storedRevision, previous, err := e.Store.NotificationSettings(ctx)
	if err != nil {
		return err
	}
	if storedRevision != revision {
		return sqlite.ErrNotificationConflict
	}
	if len(previous) > 0 {
		previous, err = e.Box.Open(previous, secret.NotificationSettingsAAD())
		if err != nil {
			return errors.New("could not decrypt notification settings")
		}
	}
	body, err := storageformat.MergeSettingsJSON(previous, settings)
	if err != nil {
		return err
	}
	sealed, err := e.Box.Seal(body, secret.NotificationSettingsAAD())
	if err != nil {
		return err
	}
	return e.Store.SaveNotificationSettings(ctx, revision, sealed, actor)
}
