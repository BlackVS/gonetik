package webui

import (
	"context"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestJobCreateExportMode(t *testing.T) {
	for _, tc := range []struct {
		name, kind, mode, want string
		status                 int
	}{
		{"plain", "config_backup", "false", "false", 303},
		{"sensitive", "config_backup", "true", "true", 303},
		{"legacy", "config_backup", "", "false", 303},
		{"invalid", "config_backup", "yes", "", 400},
		{"binary", "binary_backup", "true", "", 303},
		{"facts", "facts", "true", "", 303},
		{"update", "update_check", "true", "", 303},
		{"audit", "config_audit", "", "", 303},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, st := testUI(t)
			form := url.Values{"csrf": {"csrf-test"}, "name": {tc.name}, "kind": {tc.kind}, "cron": {"0 2 * * 0"}, "sensitive": {tc.mode}}
			r := httptest.NewRequest("POST", "/ui/jobs", strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status {
				t.Fatalf("status %d: %s", w.Code, w.Body.String())
			}
			def, err := st.JobDefByID(context.Background(), 1)
			if tc.status == 400 {
				if err == nil {
					t.Fatal("invalid mode created a job")
				}
				return
			}
			if err != nil || string(def.Kind) != tc.kind || def.Params["sensitive"] != tc.want {
				t.Fatalf("saved options: %v, %v", def.Params, err)
			}
			if tc.kind != "config_backup" && len(def.Params) != 0 {
				t.Fatalf("unexpected options: %v", def.Params)
			}
		})
	}
}
