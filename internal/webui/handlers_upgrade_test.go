package webui

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/BlackVS/gonetik/internal/selfupdate"
	"github.com/go-chi/chi/v5"
)

type fakeUpgrader struct {
	mu             sync.Mutex
	status         selfupdate.Status
	applied        int
	checkedEdition string
	failReads      int
	savedSettings  selfupdate.Settings
}

func (f *fakeUpgrader) call(_ context.Context, method, path string, input any) (selfupdate.Status, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if path == "/status" && f.failReads > 0 {
		f.failReads--
		return selfupdate.Status{}, errors.New("service restarting")
	}
	if method == "POST" {
		switch path {
		case "/source":
			settings := input.(selfupdate.Settings)
			f.savedSettings = settings
			f.status.URL = settings.URL
			f.status.Kind = settings.Kind
			f.status.Revision++
			f.status.HasToken = settings.Token != ""
			f.status.Preview = nil
		case "/check":
			f.checkedEdition, _ = input.(map[string]any)["edition"].(string)
			f.status.Phase = "ready"
			f.status.Preview = &selfupdate.Preview{ID: "verified-preview", Installed: "v0.8.1", Candidate: selfupdate.Candidate{Release: selfupdate.Manifest{Version: "v0.9.0", Notes: "Signed release notes"}}}
		case "/apply":
			f.applied++
			f.status.Busy = true
			f.status.Phase = "upgrading"
			f.status.Preview = nil
		}
	}
	return f.status, nil
}

func upgradeUI(t *testing.T) (http.Handler, *fakeUpgrader) {
	t.Helper()
	_, store := testUI(t)
	fake := &fakeUpgrader{status: selfupdate.Status{Configured: true, Kind: "gitea", URL: "https://forge.example.test/owner/repo", HasToken: true, Revision: 1, Phase: "ready", Preview: &selfupdate.Preview{ID: "verified-preview", Installed: "v0.8.1", Candidate: selfupdate.Candidate{Release: selfupdate.Manifest{Version: "v0.9.0", Notes: "Signed release notes"}}}}}
	u := newUI(Config{Store: store, Sessions: fakeSessions{}, Version: "v0.8.1", UpgradeCall: fake.call})
	router := chi.NewRouter()
	router.Mount("/ui", u.routes())
	return router, fake
}

func TestUpgradeRequiresNamedOneUseConfirmation(t *testing.T) {
	h, fake := upgradeUI(t)
	path := "/ui/admin/upgrade/apply"
	response := postAction(h, path, url.Values{"csrf": {"csrf-test"}, "preview": {"verified-preview"}})
	if !strings.Contains(response.Body.String(), "v0.8.1 to v0.9.0") || !strings.Contains(response.Body.String(), "rollback backup") {
		t.Fatal(response.Body.String())
	}
	if fake.applied != 0 {
		t.Fatal("started before confirmation")
	}
	confirmed := confirmAction(t, h, path, response)
	if confirmed.Code != 303 || fake.applied != 1 {
		t.Fatalf("confirmation failed: %d %s", confirmed.Code, confirmed.Body.String())
	}
	confirmAction(t, h, path, response)
	if fake.applied != 1 {
		t.Fatal("replay started another upgrade")
	}
}

func TestUpgradeRejectsStalePreview(t *testing.T) {
	h, fake := upgradeUI(t)
	response := postAction(h, "/ui/admin/upgrade/apply", url.Values{"csrf": {"csrf-test"}, "preview": {"verified-preview"}})
	fake.status.Preview.ID = "replacement-preview"
	confirmed := confirmAction(t, h, "/ui/admin/upgrade/apply", response)
	if confirmed.Code != 409 || fake.applied != 0 {
		t.Fatal("accepted a changed preview")
	}
}

func TestUpgradeRejectsUnauthorizedAndMissingCSRF(t *testing.T) {
	for _, path := range []string{"status", "source", "check", "apply"} {
		for _, mode := range []string{"reader", "anonymous", "missing-csrf"} {
			if path == "status" && mode == "missing-csrf" {
				continue
			}
			t.Run(path+"/"+mode, func(t *testing.T) {
				_, store := testUI(t)
				var sessions Sessions = readSessions{}
				if mode == "anonymous" {
					sessions = noSessions{}
				} else if mode == "missing-csrf" {
					sessions = fakeSessions{}
				}
				called := false
				u := newUI(Config{Store: store, Sessions: sessions, UpgradeCall: func(context.Context, string, string, any) (selfupdate.Status, error) {
					called = true
					return selfupdate.Status{}, nil
				}})
				router := chi.NewRouter()
				router.Mount("/ui", u.routes())
				method := "POST"
				if path == "status" {
					method = "GET"
				}
				req := httptest.NewRequest(method, "/ui/admin/upgrade/"+path, nil)
				if mode != "missing-csrf" {
					req.Header.Set("X-CSRF-Token", "csrf-test")
				}
				response := httptest.NewRecorder()
				router.ServeHTTP(response, req)
				want := http.StatusForbidden
				if mode == "anonymous" {
					want = http.StatusSeeOther
				}
				if response.Code != want || called {
					t.Fatalf("status=%d, privileged helper contacted=%v", response.Code, called)
				}
			})
		}
	}
}

func TestUpgradeStatusAndSourceNeverRenderSecret(t *testing.T) {
	h, fake := upgradeUI(t)
	response := postAction(h, "/ui/admin/upgrade/source", url.Values{"csrf": {"csrf-test"}, "revision": {"1"}, "kind": {"gitea"}, "repository": {"https://forge.example.test/owner/repo"}, "token": {"private-example-token"}})
	if response.Code != 303 {
		t.Fatal(response.Body.String())
	}
	page := httptest.NewRecorder()
	h.ServeHTTP(page, httptest.NewRequest("GET", "/ui/admin?tab=instance", nil))
	if page.Code != 200 || strings.Contains(page.Body.String(), "private-example-token") {
		t.Fatal("source save failed or leaked credentials")
	}
	fake.failReads = 1
	fragment := httptest.NewRecorder()
	h.ServeHTTP(fragment, httptest.NewRequest("GET", "/ui/admin/upgrade/status?watch=1", nil))
	if !strings.Contains(fragment.Body.String(), "Waiting for the service to return") || !strings.Contains(fragment.Body.String(), "every 5s") {
		t.Fatal("restart lost reconnection behavior")
	}
}

func TestUpgradeHomeConversionDisclosesSuspension(t *testing.T) {
	h, fake := upgradeUI(t)
	fake.status.Preview.Installed = "v0.16.0"
	fake.status.Preview.Candidate.Release.Version = "v0.16.0"
	fake.status.Preview.Candidate.Release.Edition = "home"
	fake.status.Preview.Candidate.Transition = &selfupdate.Transition{From: "pro", To: "home", Digest: "fixture", SuspendedSchedules: []string{"Weekly report", "Remote copies"}, StorageMonitors: 1, PendingWebhook: 3, PendingStorage: 4}
	response := postAction(h, "/ui/admin/upgrade/apply", url.Values{"csrf": {"csrf-test"}, "preview": {"verified-preview"}})
	for _, want := range []string{"pro v0.16.0 to home v0.16.0", "2 Pro schedules", "1 storage checks", "3 pending webhook deliveries", "4 pending storage alerts", "suspended deliveries are not replayed"} {
		if !strings.Contains(response.Body.String(), want) {
			t.Fatalf("missing %q: %s", want, response.Body.String())
		}
	}
	if fake.applied != 0 {
		t.Fatal("conversion ran without confirmation")
	}
	confirmed := confirmAction(t, h, "/ui/admin/upgrade/apply", response)
	if confirmed.Code != 303 || fake.applied != 1 {
		t.Fatalf("confirmation failed: %d", confirmed.Code)
	}
}

func TestUpgradeConversionOptInIsExplicit(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(strconv.FormatBool(enabled), func(t *testing.T) {
			_, store := testUI(t)
			checked := false
			u := newUI(Config{Store: store, Sessions: fakeSessions{}, UpgradeCall: func(_ context.Context, method, path string, input any) (selfupdate.Status, error) {
				if path == "/check" {
					checked = true
					values := input.(map[string]any)
					if values["convert_home"] != enabled || values["target"] != "v0.16.0" || values["edition"] != "home" {
						t.Fatal(values)
					}
				}
				return selfupdate.Status{Revision: 1}, nil
			}})
			router := chi.NewRouter()
			router.Mount("/ui", u.routes())
			values := url.Values{"csrf": {"csrf-test"}, "revision": {"1"}, "target": {"v0.16.0"}, "edition": {"home"}}
			if enabled {
				values.Set("convert_home", "1")
			}
			response := postAction(router, "/ui/admin/upgrade/check", values)
			if response.Code != 303 || !checked {
				t.Fatalf("check not submitted: %d %s", response.Code, response.Body.String())
			}
		})
	}
}

func TestUpgradeSourcePreset(t *testing.T) {
	for _, source := range []string{"community", "custom", "subscription", "unknown"} {
		t.Run(source, func(t *testing.T) {
			h, fake := upgradeUI(t)
			result := postAction(h, "/ui/admin/upgrade/source", url.Values{"csrf": {"csrf-test"}, "revision": {"1"}, "source": {source}, "kind": {"gitea"}, "repository": {"https://mirror.example.test/releases"}, "token": {"never-forward-this"}})
			switch source {
			case "community":
				if result.Code != 303 || fake.savedSettings.Kind != "github" || fake.savedSettings.URL != communityUpgradeRepository || fake.savedSettings.Token != "" || !fake.savedSettings.ClearToken || fake.savedSettings.Revision != 1 {
					t.Fatalf("preset did not isolate credentials: status=%d", result.Code)
				}
			case "custom":
				if result.Code != 303 || fake.savedSettings.URL != "https://mirror.example.test/releases" || fake.savedSettings.Token != "never-forward-this" {
					t.Fatal("custom source changed")
				}
			default:
				if result.Code != 400 || fake.status.Revision != 1 {
					t.Fatal("unsupported selection mutated settings")
				}
			}
		})
	}
}

func TestUpgradeSourceRendering(t *testing.T) {
	for _, configured := range []bool{false, true} {
		h, fake := upgradeUI(t)
		fake.status.Configured = configured
		if !configured {
			fake.status.URL = ""
		}
		page := httptest.NewRecorder()
		h.ServeHTTP(page, httptest.NewRequest("GET", "/ui/admin?tab=instance", nil))
		html := page.Body.String()
		for _, want := range []string{"Subscription — not available yet", "Advanced source settings", "does not change your installed edition", "clears any saved repository token"} {
			if !strings.Contains(html, want) {
				t.Fatalf("missing %q", want)
			}
		}
		if strings.Contains(html, `<details id="upgrade-custom-source" open`) {
			t.Fatal("technical details must start collapsed")
		}
		want := `value="custom" selected`
		if !configured {
			want = `value="community" selected`
		}
		if !strings.Contains(html, want) {
			t.Fatalf("missing selection %s", want)
		}
	}
}

func TestUpgradeChangelog(t *testing.T) {
	h, f := upgradeUI(t)
	c := &f.status.Preview.Candidate
	c.Transition = &selfupdate.Transition{From: "home", To: "pro"}
	c.Release.Edition = "pro"
	c.Release.Notes = "## [0.18.0]\r\n### Added\r\n- **Check** `<img>`\r\n  continued\r\n- second\n\n<script>alert(1)</script> [link](https://example.invalid) **missing"
	for _, path := range []string{"/ui/admin?tab=instance", "/ui/admin/upgrade/status"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		body := w.Body.String()
		for _, part := range []string{`<option value="pro" selected>`, "Edition: home → pro", "Project signature", `<details class="upgrade-changelog">`, "<h4>[0.18.0]</h4>", "<h5>Added</h5>", "<ul><li><strong>Check</strong> <code>&lt;img&gt;</code>", "continued</li><li>second</li></ul>", "&lt;script&gt;alert(1)&lt;/script&gt; [link](https://example.invalid) **missing"} {
			if !strings.Contains(body, part) {
				t.Errorf("%s missing %q", path, part)
			}
		}
		if strings.Index(body, "Edition: home") > strings.Index(body, "Refresh upgrade status") || strings.Index(body, "Refresh upgrade status") > strings.Index(body, "<summary>Changelog") {
			t.Error("preview order")
		}
	}
	c.Release.Notes = " \r\n"
	c.Release.Edition = ""
	c.Transition = nil
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/ui/admin/upgrade/status", nil))
	if strings.Contains(w.Body.String(), "upgrade-changelog") || strings.Contains(w.Body.String(), " selected>") || !strings.Contains(w.Body.String(), "Refresh upgrade status") {
		t.Error("empty legacy preview")
	}
}
