package notify

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/BlackVS/gonetik/internal/capability"
)

// Factories snapshot and validate only their own settings, without network I/O.
// Email also validates its identity fields when disabled. Disabled Telegram and
// webhook settings are drafts and are not activated. TestSMTP is the only live
// connection operation in this registration.
// Describe returns a fresh, value-free projection of compiled descriptors.
type Factories struct {
	Describe func() []ChannelSchema
	Email    func(Settings) (Notifier, error)
	Telegram func(Settings) (Notifier, error)
	Webhook  func(Settings) (Notifier, error)
	TestSMTP func(context.Context, Settings) error
}

// Registry is frozen at composition. Its zero value has no delivery adapters.
// It never substitutes a successful no-op for an absent sender.
type Registry struct{ factories Factories }

func NewRegistry(f Factories) (Registry, error) {
	if (f.Email == nil) != (f.TestSMTP == nil) {
		return Registry{}, errors.New("email delivery and connection testing must be registered together")
	}
	return Registry{factories: f}, nil
}

func (r Registry) Has(id capability.ID) bool {
	switch id {
	case capability.Email:
		return r.factories.Email != nil
	case capability.Telegram:
		return r.factories.Telegram != nil
	case capability.Webhook:
		return r.factories.Webhook != nil
	default:
		return false
	}
}

func (r Registry) Require(id capability.ID) error {
	if r.Has(id) {
		return nil
	}
	return (capability.Set{}).Require(id)
}

// Destinations returns a non-nil snapshot, including when no adapter is present.
// Unavailable credentials remain opaque; available adapters still validate.
func (r Registry) Destinations(c Settings) ([]Destination, error) {
	out := make([]Destination, 0, 3)
	appendSender := func(id string, factory func(Settings) (Notifier, error)) error {
		sender, err := factory(c)
		if err != nil {
			return err
		}
		if sender == nil {
			return errors.New("notification adapter returned no sender")
		}
		out = append(out, Destination{ID: id, Notifier: sender})
		return nil
	}
	// Preserve the legacy order and identity framing exactly.
	if c.WebhookURL != "" && r.factories.Webhook != nil {
		if err := appendSender("webhook", r.factories.Webhook); err != nil {
			return nil, err
		}
	}
	if c.Telegram.Enabled && r.factories.Telegram != nil {
		bot, _, _ := strings.Cut(c.Telegram.BotToken, ":")
		if err := appendSender(destinationID("telegram", bot, c.Telegram.ChatID), r.factories.Telegram); err != nil {
			return nil, err
		}
	}
	if r.factories.Email != nil {
		sender, err := r.factories.Email(c)
		if err != nil {
			return nil, err
		}
		if c.Email.Enabled {
			if sender == nil {
				return nil, errors.New("notification adapter returned no sender")
			}
			out = append(out, Destination{ID: destinationID("email", c.Email.Address, string(c.Email.Mode), c.Email.Username, c.Email.From, c.Email.To), Notifier: sender})
		}
	}
	return out, nil
}

// CheckChanges protects unavailable settings on edits to other channels.
func (r Registry) CheckChanges(before, after Settings) error {
	if before.Email != after.Email && !r.Has(capability.Email) {
		return r.Require(capability.Email)
	}
	if before.Telegram != after.Telegram && !r.Has(capability.Telegram) {
		return r.Require(capability.Telegram)
	}
	if before.WebhookURL != after.WebhookURL && !r.Has(capability.Webhook) {
		return r.Require(capability.Webhook)
	}
	return nil
}

func (r Registry) TestSMTP(ctx context.Context, c Settings) error {
	if err := r.Require(capability.Email); err != nil {
		return err
	}
	return r.factories.TestSMTP(ctx, c)
}

// JSON framing and the version are a persisted destination identity contract.
func destinationID(channel string, fields ...string) string {
	body, _ := json.Marshal(fields)
	return fmt.Sprintf("%s:v1:%x", channel, sha256.Sum256(body))
}

// ChannelSchema is the public metadata contract. It cannot carry stored values.
// The edition-specific composition owns the private adapter imports.
type ChannelSchema struct {
	ID          string         `json:"id"`
	Label       string         `json:"label"`
	Format      string         `json:"format"`
	CanProbe    bool           `json:"can_probe"`
	HostManaged bool           `json:"host_managed"`
	Fields      []ChannelField `json:"fields"`
}

type ChannelField struct {
	ID       string   `json:"id"`
	Label    string   `json:"label"`
	Kind     string   `json:"kind"`
	Required bool     `json:"required"`
	Options  []string `json:"options,omitempty"`
}

type ChannelList struct {
	Channels []ChannelSchema `json:"channels"`
}

// Channels returns all registered schemas or one exact match. A nil selector
// lists channels. An explicit empty or unknown ID is never a wildcard.
func (r Registry) Channels(id *string) (ChannelList, error) {
	list := ChannelList{Channels: []ChannelSchema{}}
	if r.factories.Describe != nil {
		list.Channels = r.factories.Describe()
	}
	if id == nil {
		return list, nil
	}
	for _, ch := range list.Channels {
		if ch.ID == *id {
			return ChannelList{Channels: []ChannelSchema{ch}}, nil
		}
	}
	return ChannelList{}, errors.New("notification channel unavailable")
}
