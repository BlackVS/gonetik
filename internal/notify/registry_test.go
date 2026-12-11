package notify

import (
	"context"
	"errors"
	"testing"

	"github.com/BlackVS/gonetik/internal/capability"
)

type counterSender struct{ sends *int }

func (s counterSender) Notify(context.Context, Event) error { *s.sends++; return nil }

func TestRegistryAbsentAdaptersPreserveSettings(t *testing.T) {
	var r Registry
	var settings Settings
	settings.Email.Enabled, settings.Telegram.Enabled = true, true
	settings.Email.TrustedCAPEM = "retained invalid trust, never activated here"
	settings.Email.Password, settings.Telegram.BotToken = "retained email secret", "retained Telegram secret"
	settings.WebhookURL = "retained webhook"
	before := settings
	destinations, err := r.Destinations(settings)
	if err != nil || destinations == nil || len(destinations) != 0 || settings != before {
		t.Fatal("absent adapters changed settings or returned a legacy fallback", err)
	}
	err = r.TestSMTP(t.Context(), settings)
	var unavailable *capability.Unavailable
	if !errors.As(err, &unavailable) || unavailable.Code != "capability_unavailable" || unavailable.Capability != capability.Email {
		t.Fatal("missing SMTP implementation did not refuse explicitly", err)
	}
	settings.Email.Password = "replacement"
	if !errors.As(r.CheckChanges(before, settings), &unavailable) {
		t.Fatal("unavailable secret could be overwritten")
	}
}

func TestRegistryUsesOnlyRegisteredChannels(t *testing.T) {
	factories, sends := 0, 0
	rejected := errors.New("invalid available email")
	r, err := NewRegistry(Factories{
		Email: func(s Settings) (Notifier, error) {
			factories++
			if s.Email.Enabled && s.Email.Address == "bad" {
				return nil, rejected
			}
			return counterSender{&sends}, nil
		},
		TestSMTP: func(context.Context, Settings) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	settings := Settings{WebhookURL: "unavailable webhook", BackupAlerts: true}
	destinations, err := r.Destinations(settings)
	if err != nil || len(destinations) != 0 || sends != 0 {
		t.Fatal("webhook-only settings became effective", err)
	}
	settings.Email.Enabled, settings.Email.Address = true, "relay:25"
	settings.Email.From, settings.Email.To = "sender@example.test", "recipient@example.test"
	destinations, err = r.Destinations(settings)
	if err != nil || len(destinations) != 1 || sends != 0 {
		t.Fatal("available email was not isolated", err)
	}
	id := destinations[0].ID
	if err := destinations[0].Notifier.Notify(t.Context(), Event{}); err != nil || sends != 1 {
		t.Fatal(err)
	}
	settings.Email.Password = "rotated secret"
	rotated, err := r.Destinations(settings)
	if err != nil || rotated[0].ID != id {
		t.Fatal("secret rotation changed delivery identity", err)
	}
	settings.Email.Address = "bad"
	if _, err := r.Destinations(settings); !errors.Is(err, rejected) {
		t.Fatal("available adapter validation was bypassed", err)
	}
	if factories != 4 {
		t.Fatal("unexpected factory calls", factories)
	}
}

func TestRegistryRequiresCompleteEmailAdapter(t *testing.T) {
	if _, err := NewRegistry(Factories{Email: func(Settings) (Notifier, error) { return Nop{}, nil }}); err == nil {
		t.Fatal("partial SMTP registration accepted")
	}
}
