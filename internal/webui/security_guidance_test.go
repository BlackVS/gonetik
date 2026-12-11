package webui

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/jobs"
	"github.com/BlackVS/gonetik/internal/snapshot"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

func TestSecurityRecoveryGuidanceByRole(t *testing.T) {
	admin, st := testUI(t)
	if _, err := st.CreateDevice(context.Background(), domain.Device{Name: "fixture", Address: "192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	id, err := st.CreateDevice(ctx, domain.Device{Name: "expired", Address: "192.0.2.2"})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := st.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: id, OSVersion: "7.24.2", SHA256: "fixture"}, snapshot.Compress(""), snapshot.Compress(""))
	if err != nil {
		t.Fatal(err)
	}
	rev, err := st.ConfigCheckRevision(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(-48 * time.Hour)
	report, err := json.Marshal(jobs.ConfigAuditReport{SnapshotID: snap, OSVersion: "7.24.2", OK: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveConfigCheck(ctx, sqlite.ConfigCheck{DeviceID: id, Revision: rev, RulesVersion: sqlite.ConfigCheckRulesVersion, CheckedAt: at, ValidUntil: at.Add(24 * time.Hour), Complete: true, Report: report}); err != nil {
		t.Fatal(err)
	}
	reader := Handler(Config{Store: st, Sessions: readSessions{}})
	for _, tc := range []struct {
		name    string
		handler http.Handler
		prefix  string
		admin   bool
	}{
		{"admin", admin, "/ui", true}, {"reader", reader, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			get := func(path string) string {
				t.Helper()
				w := httptest.NewRecorder()
				tc.handler.ServeHTTP(w, httptest.NewRequest("GET", tc.prefix+path, nil))
				if w.Code != 200 {
					t.Fatalf("%s: %d", path, w.Code)
				}
				return w.Body.String()
			}
			for _, filter := range []string{"", "affected", "conflicts", "unsupported", "unavailable", "recheck"} {
				body := get("/security?filter=" + filter)
				if strings.Contains(body, `aria-labelledby="security-recheck-title"`) != (filter == "recheck") {
					t.Fatalf("unexpected help visibility: %s", filter)
				}
				if filter != "recheck" {
					continue
				}
				start := strings.Index(body, `<section class="panel security-recheck"`)
				help := body[start : start+strings.Index(body[start:], "</section>")]
				if tc.admin {
					for _, want := range []string{"<strong>Edit</strong>", "saved router, group and tag targets", "Update → Check now", "Refresh sources now", "Details"} {
						if !strings.Contains(help, want) {
							t.Fatalf("missing admin guidance %q", want)
						}
					}
				} else {
					if !strings.Contains(help, "Ask an administrator") || !strings.Contains(help, "share its status") {
						t.Fatal("reader has no handoff guidance")
					}
					for _, forbidden := range []string{"Update → Check now", "<strong>Run now</strong>", "<strong>Edit</strong>", "<strong>Refresh sources now</strong>"} {
						if strings.Contains(help, forbidden) {
							t.Fatalf("reader directed to admin control %q", forbidden)
						}
					}
				}
			}
			body := get("/security/config-checks/1")
			if tc.admin {
				if !strings.Contains(body, "config-check-recovery") || !strings.Contains(body, "inspect its export mode and saved targets") {
					t.Fatal("missing backup recovery guidance")
				}
			} else {
				for _, path := range []string{"/security/config-checks/1", "/security/config-checks/2"} {
					body = get(path)
					if !strings.Contains(body, "Ask an administrator to run Config checks") || !strings.Contains(body, "If a snapshot number or warning is shown") {
						t.Fatalf("reader handoff assumes unavailable evidence: %s", path)
					}
					if strings.Contains(body, "Check now") || strings.Contains(body, "then run a Config audit job") || strings.Contains(body, "using the export mode named in the warning") {
						t.Fatalf("reader directed to missing evidence or unavailable action: %s", path)
					}
				}
			}
		})
	}
}
