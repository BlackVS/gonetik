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
