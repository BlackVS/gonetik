package webui

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/retention"
)

func TestAdminRetentionSummary(t *testing.T) {
	h, s := testUI(t)
	ctx := context.Background()
	check := func(want, absent string) {
		t.Helper()
		for _, hx := range []bool{false, true} {
			r := httptest.NewRequest("GET", "/ui/admin?tab=backups", nil)
			if hx {
				r.Header.Set("HX-Request", "true")
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			body := w.Body.String()
			if w.Code != 200 || !strings.Contains(body, want) || strings.Contains(body, absent) || !strings.Contains(body, "Audit log retention is separate:") {
				t.Fatalf("hx=%v: status=%d, want %q, absent %q; body=%s", hx, w.Code, want, absent, body)
			}
		}
	}
	check("Active policy: legacy configuration", "Legacy backup settings (inactive)")
	p := retention.Policy{KeepLast: 4, Weekly: 3, Monthly: 2, Yearly: 1, Timezone: "UTC"}
	if _, err := s.SaveRetentionDraft(ctx, p, 0, "operator"); err != nil {
		t.Fatal(err)
	}
	check("Active policy: legacy configuration", "calendar-retention-summary")
	if _, err := s.SelectRetentionDraft(ctx, 1, 0, "operator"); err != nil {
		t.Fatal(err)
	}
	check("Active policy: calendar", "Active policy: legacy configuration")
	check("Legacy backup settings (inactive)", "(config-driven)")
	p.KeepLast = 99
	if _, err := s.SaveRetentionDraft(ctx, p, 1, "editor"); err != nil {
		t.Fatal(err)
	}
	check("<tr><td>Keep last</td><td>4</td></tr>", "<td>99</td>")
	check("selected copy of draft revision 1", "selected copy of draft revision 2")
	for _, row := range []string{"Weekly</td><td>3", "Monthly</td><td>2", "Yearly</td><td>1", "Timezone</td><td>UTC"} {
		check(row, "retention-unavailable")
	}
	if _, err := s.SelectLegacyRetention(ctx, 1, "operator"); err != nil {
		t.Fatal(err)
	}
	check("Active policy: legacy configuration", "calendar-retention-summary")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	check("Could not load the active backup policy", "Active policy:")
}
