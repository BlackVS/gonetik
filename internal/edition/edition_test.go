package edition

import (
	"github.com/BlackVS/gonetik/internal/capability"
	"github.com/BlackVS/gonetik/internal/jobs"
	"testing"
)

func TestCompiledComposition(t *testing.T) {
	r := Current()
	e := &jobs.Engine{}
	r.Configure(e)
	home := r.Name == "home" || r.Name == "pro" || r.Name == "full"
	pro := r.Name == "pro" || r.Name == "full"
	if r.Name != "community" && !home {
		t.Fatalf("unknown edition %q", r.Name)
	}
	for _, id := range []capability.ID{capability.Passkey, capability.HardwareFactor, capability.Email, capability.Telegram, capability.Changes, capability.Firewall, capability.WireGuard} {
		if e.Capabilities.Has(id) != home {
			t.Fatalf("%s: %s", r.Name, id)
		}
	}
	for _, id := range []capability.ID{capability.S3, capability.Webhook, capability.PDF, capability.ReportSchedule} {
		if e.Capabilities.Has(id) != pro {
			t.Fatalf("%s: %s", r.Name, id)
		}
	}
	if (r.Passkeys != nil) != home || (e.Changes != nil) != home || (e.WireGuard != nil) != home {
		t.Fatal("Home service registration mismatch")
	}
	if (e.Reports != nil) != pro || (e.ExternalCopies != nil) != pro || (e.StorageHealth != nil) != pro {
		t.Fatal("Pro service registration mismatch")
	}
	for _, id := range []capability.ID{capability.Email, capability.Telegram, capability.Webhook} {
		if e.NotificationAdapters.Has(id) != e.Capabilities.Has(id) {
			t.Fatalf("delivery registration %s", id)
		}
	}
}

func TestNotificationSchemas(t *testing.T) {
	root := Current()
	registry := root.Notifications
	list, err := registry.Channels(nil)
	if err != nil || list.Channels == nil {
		t.Fatal(err)
	}
	expected := map[string]int{"community": 0, "home": 2, "pro": 3, "full": 3}[root.Name]
	if len(list.Channels) != expected {
		t.Fatal(root.Name, list)
	}
	for _, ch := range list.Channels {
		if !registry.Has(capability.ID("notify."+ch.ID)) || ch.HostManaged != (ch.ID == "webhook") || ch.CanProbe != (ch.ID == "email") {
			t.Fatal(ch)
		}
		for _, f := range ch.Fields {
			if f.ID == "mode" {
				f.Options[0] = "mutated"
			}
		}
	}
	for _, id := range []string{"", "Email", " telegram", "webhook ", "missing"} {
		if _, err := registry.Channels(&id); err == nil {
			t.Fatal(id)
		}
	}
	if expected == 0 {
		return
	}
	id := "email"
	one, err := registry.Channels(&id)
	if err != nil || len(one.Channels) != 1 {
		t.Fatal(err)
	}
	for _, f := range one.Channels[0].Fields {
		if f.ID == "mode" && f.Options[0] == "mutated" {
			t.Fatal("shared options")
		}
	}
}
