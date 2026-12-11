package jobs

import (
	"context"
	"encoding/json"
	"github.com/BlackVS/gonetik/internal/config"
	"github.com/BlackVS/gonetik/internal/notify"
	"github.com/BlackVS/gonetik/internal/secret"
	"testing"
)

func TestNotificationModuleReturnRequiresExplicitResume(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t, nil, nil)
	e.Box, _ = secret.New(make([]byte, 32))
	settings := config.Notifications{BackupAlerts: true, WebhookURL: "https://example.invalid/hook"}
	e.HostNotifications = &settings
	settings.Telegram.Enabled = true
	settings.Telegram.BotToken = "123:token"
	settings.Telegram.ChatID = "-123"
	body, _ := json.Marshal(settings)
	sealed, _ := e.Box.Seal(body, secret.NotificationSettingsAAD())
	if err := st.SaveNotificationSettings(ctx, 0, sealed, "fixture"); err != nil {
		t.Fatal(err)
	}
	available, _ := notify.NewRegistry(notify.Factories{
		Email:    func(notify.Settings) (notify.Notifier, error) { return &captureNotify{}, nil },
		Telegram: func(notify.Settings) (notify.Notifier, error) { return &captureNotify{}, nil },
		Webhook:  func(notify.Settings) (notify.Notifier, error) { return &captureNotify{}, nil },
		TestSMTP: func(context.Context, notify.Settings) error { return nil },
	})
	e.NotificationAdapters = notify.Registry{}
	if err := e.SuspendUnavailableNotifications(ctx, "confirmed-conversion"); err != nil {
		t.Fatal(err)
	}
	// Returning the adapters cannot turn saved enablement into effective delivery.
	e.NotificationAdapters = available
	effective, _, err := e.NotificationDeliverySettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	destinations, err := e.NotificationAdapters.Destinations(effective)
	if err != nil || len(destinations) != 0 {
		t.Fatal("module return resumed delivery", err)
	}
	retained, _, err := e.NotificationSettings(ctx)
	if err != nil || retained.Telegram != settings.Telegram || retained.WebhookURL != settings.WebhookURL || !retained.BackupAlerts {
		t.Fatal("suspension changed saved settings", err)
	}
	if err = e.ResumeNotificationChannel(ctx, "telegram", "operator"); err != nil {
		t.Fatal(err)
	}
	effective, _, err = e.NotificationDeliverySettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	destinations, err = e.NotificationAdapters.Destinations(effective)
	if err != nil || len(destinations) != 1 || destinations[0].ID == "webhook" {
		t.Fatal("resume changed another destination", err)
	}
}
