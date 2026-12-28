package webui

import (
	"context"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/driver"
	"github.com/BlackVS/gonetik/internal/jobs"
	"github.com/go-chi/chi/v5"
)

func TestDeviceFactsUpdateActions(t *testing.T) {
	h, st := testUI(t)
	ctx := context.Background()
	id, err := st.CreateDevice(ctx, domain.Device{Name: "router", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	reader := chi.NewRouter()
	reader.Mount("/ui", Handler(Config{Store: st, Sessions: readSessions{}, Logger: slog.New(slog.DiscardHandler)}))
	for _, tc := range []struct {
		name, current, latest, firmware, offered string
		available                                bool
		buttons                                  int
	}{
		{"both", "7.25", "7.25.1", "7.25", "7.25.1", true, 2},
		{"firmware only", "7.25.1", "7.25.1", "7.25", "7.25.1", false, 1},
		{"current", "7.25.1", "7.25.1", "7.25.1", "7.25.1", false, 0},
		{"older firmware offer", "7.25.1", "7.25.1", "7.25.1", "7.25", false, 0},
		{"CHR", "7.25", "7.25.1", "", "", true, 1},
		{"stale equal offer", "7.25.1", "7.25.1", "", "", true, 0},
		{"stale lower offer", "7.26", "7.25.1", "", "", true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := st.RecordDeviceVersions(ctx, id, domain.Device{OSVersion: tc.current, LatestVersion: tc.latest, UpdateChannel: "stable", FirmwareCurrent: tc.firmware, FirmwareAvailable: tc.offered, UpdateAvailable: tc.available}, tc.name == "CHR"); err != nil {
				t.Fatal(err)
			}
			for _, readOnly := range []bool{false, true} {
				w := httptest.NewRecorder()
				r := httptest.NewRequest("GET", "/ui/devices/1", nil)
				if readOnly {
					reader.ServeHTTP(w, r)
				} else {
					h.ServeHTTP(w, r)
				}
				_, facts, found := strings.Cut(w.Body.String(), `<section class="facts">`)
				facts, _, _ = strings.Cut(facts, "</section>")
				if w.Code != 200 || !found || !strings.Contains(facts, "<td>RouterOS</td>") {
					t.Fatal(w.Body.String())
				}
				want := tc.buttons
				if readOnly {
					want = 0
				}
				if got := strings.Count(facts, `hx-post="/ui/devices/1/update"`); got != want {
					t.Fatalf("readOnly=%v: %d buttons, want %d", readOnly, got, want)
				}
				if strings.Contains(facts, "<td>RouterBOARD firmware</td>") != (tc.firmware != "") {
					t.Fatalf("unexpected firmware row: %s", facts)
				}
			}
		})
	}
}

func TestUpdateDrilldownAndSavedCheck(t *testing.T) {
	h, st := testUI(t)
	ctx := context.Background()
	for i := 0; i < 102; i++ {
		id, err := st.CreateDevice(ctx, domain.Device{Name: fmt.Sprintf("router-%03d", i), Address: "x", OSVersion: "7.25"})
		if err != nil {
			t.Fatal(err)
		}
		if i > 0 {
			if err := st.RecordDeviceUpdateCheck(ctx, id, "7.25", "7.25.1", "stable", "", "", true); err != nil {
				t.Fatal(err)
			}
		}
	}
	for path, want := range map[string]string{
		"/ui/":                              `href="/ui/devices?filter=updates"`,
		"/ui/devices?filter=updates":        "101 total",
		"/ui/devices?filter=updates&page=2": "router-101",
		"/ui/devices/2/update-fragment":     "Update RouterOS to 7.25.1",
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 200 || !strings.Contains(w.Body.String(), want) {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
		if strings.Contains(path, "filter=updates") && strings.Contains(w.Body.String(), ">router-000<") {
			t.Fatal("filter applied after paging")
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/ui/devices?filter=updates", nil))
	for _, want := range []string{"&amp;filter=updates", `?tab=update`, "Showing devices with updates available"} {
		if !strings.Contains(w.Body.String(), want) {
			t.Fatal(want)
		}
	}
}

func TestDeviceFirmwarePlatform(t *testing.T) {
	for _, tc := range []struct {
		board, arch string
		unsupported bool
	}{
		{"x86 QEMU Standard PC (i440FX + PIIX, 1996)", "x86_64", true},
		{" CHR ", "arm64", true},
		{"chr guest", "", true},
		{"x86", "", true},
		{" X86 QEMU", "", true},
		{"", " X86_64 ", true},
		{"", "x86", true},
		{"CHRtest", "", false},
		{"CCR2004", "arm64", false},
		{"", "", false},
	} {
		t.Run(tc.board+"-"+tc.arch, func(t *testing.T) {
			h, st := testUI(t)
			ctx := context.Background()
			id, err := st.CreateDevice(ctx, domain.Device{Name: "router", Address: "x"})
			if err != nil {
				t.Fatal(err)
			}
			if err := st.UpdateDeviceFacts(ctx, id, domain.Device{Board: tc.board, Arch: tc.arch, OSVersion: "7.24.2"}); err != nil {
				t.Fatal(err)
			}
			for _, fw := range []string{"", "7.24"} {
				if err := st.RecordDeviceUpdateCheck(ctx, id, "7.24.2", "7.25.3", "stable", fw, "7.24.2", true); err != nil {
					t.Fatal(err)
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, httptest.NewRequest("GET", "/ui/devices/1?tab=update", nil))
				body := w.Body.String()
				if w.Code != 200 || !strings.Contains(body, "Update RouterOS to 7.25.3") ||
					!strings.Contains(body, `name="check_config_after_update"`) ||
					strings.Contains(body, `name="upgrade_firmware"`) == tc.unsupported ||
					strings.Contains(body, `name="firmware_target"`) != (!tc.unsupported && fw != "") ||
					tc.unsupported && strings.Contains(body, "RouterBOARD firmware") {
					t.Fatalf("unexpected device actions with firmware %q (status %d)", fw, w.Code)
				}
			}
		})
	}
}

func TestDeviceFirmwarePlatformConfirmation(t *testing.T) {
	h, st := testUI(t)
	ctx := context.Background()
	id, err := st.CreateDevice(ctx, domain.Device{Name: "router", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	post := func(values url.Values) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/ui/devices/1/update", strings.NewReader(values.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("X-CSRF-Token", "csrf-test")
		r.Header.Set("HX-Request", "true")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for _, field := range []string{"upgrade_firmware", "firmware_target"} {
		if err := st.UpdateDeviceFacts(ctx, id, domain.Device{Board: "CCR2004", Arch: "arm64"}); err != nil {
			t.Fatal(err)
		}
		form := url.Values{"target": {"7.25.3"}, field: {"1"}}
		w := post(form)
		_, rest, ok := strings.Cut(w.Body.String(), `name="intent" value="`)
		if !ok || !strings.Contains(w.Body.String(), "RouterBOARD") {
			t.Fatal("missing hardware confirmation", w.Body.String())
		}
		intent, _, _ := strings.Cut(rest, `"`)
		if err := st.UpdateDeviceFacts(ctx, id, domain.Device{Board: "CHR"}); err != nil {
			t.Fatal(err)
		}
		for _, values := range []url.Values{form, {"intent": {intent}}} {
			w = post(values)
			if w.Code != 400 || !strings.Contains(w.Body.String(), "RouterOS only") {
				t.Fatal("expected firmware refusal", w.Code, w.Body.String())
			}
		}
	}
	w := post(url.Values{"target": {"7.25.3"}, "upgrade_firmware": {""}, "check_config_after_update": {"1"}})
	if !strings.Contains(w.Body.String(), "RouterOS 7.25.3") || strings.Contains(w.Body.String(), "RouterBOARD") || !strings.Contains(w.Body.String(), "Config checks") {
		t.Fatal(w.Body.String())
	}
}

func TestFirmwareOnlyConfirmationAndProgress(t *testing.T) {
	h, st := testUI(t)
	ctx := context.Background()
	id, err := st.CreateDevice(ctx, domain.Device{Name: "router", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.RecordDeviceUpdateCheck(ctx, id, "7.25.1", "7.25.1", "stable", "7.25", "7.25.1", false); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/ui/devices/1/update-fragment", nil))
	if !strings.Contains(w.Body.String(), "Update RouterBOARD firmware to 7.25.1") {
		t.Fatal(w.Body.String())
	}
	if err := st.SetDeviceUpdateStatus(ctx, id, "7.25.1", false); err != nil {
		t.Fatal(err)
	}
	device, err := st.GetDevice(ctx, id)
	if err != nil || device.FirmwareCurrent != "" || device.FirmwareAvailable != "" {
		t.Fatalf("stale firmware metadata survived an OS-only result: %+v %v", device, err)
	}
	post := func(path string, values url.Values) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", path, strings.NewReader(values.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("X-CSRF-Token", "csrf-test")
		r.Header.Set("HX-Request", "true")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	w = post("/ui/devices/1/update", url.Values{"target": {"7.25.1"}, "firmware_target": {"7.25.1"}, "check_config_after_update": {"1"}})
	if !strings.Contains(w.Body.String(), "Reboot permission could not be verified") {
		t.Fatal("missing manual activation warning: " + w.Body.String())
	}
	_, rest, found := strings.Cut(w.Body.String(), `name="intent" value="`)
	if !found {
		t.Fatal(w.Body.String())
	}
	intent, _, _ := strings.Cut(rest, `"`)
	w = post("/ui/devices/1/update", url.Values{"intent": {intent}, "firmware_target": {"9.0"}})
	if w.Header().Get("HX-Redirect") == "" {
		t.Fatal(w.Body.String())
	}
	camp, err := st.GetCampaign(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if camp.FirmwareTarget != "7.25.1" || !camp.UpgradeFirmware || !camp.ManualFirmwareReboot || !camp.CheckConfigAfterUpdate {
		t.Fatalf("confirmation lost target: %+v", camp)
	}
	for _, state := range []domain.CampaignState{domain.CampaignDraft, domain.CampaignCanary, domain.CampaignPaused, domain.CampaignAwaitingReboot, domain.CampaignDone} {
		if _, err := st.SetCampaignState(ctx, 1, state); err != nil {
			t.Fatal(err)
		}
		w = httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/ui/campaigns/1/devices-fragment", nil))
		body := w.Body.String()
		if w.Code != 200 {
			t.Fatal(body)
		}
		if strings.Contains(body, `action="/ui/campaigns/1/run"`) != (state == domain.CampaignDraft) {
			t.Fatalf("run in %s", state)
		}
		if strings.Contains(body, `action="/ui/campaigns/1/resume"`) != (state == domain.CampaignPaused || state == domain.CampaignAwaitingReboot) {
			t.Fatalf("resume in %s", state)
		}
		if state == domain.CampaignAwaitingReboot && !strings.Contains(body, "Verify reboot and continue") {
			t.Fatal(body)
		}
		if state == domain.CampaignAwaitingReboot {
			if err := st.BeginCampaignFirmware(ctx, 1, id, "7.25.1", "7.25.1"); err != nil {
				t.Fatal(err)
			}
			if err := st.AcknowledgeCampaignFirmware(ctx, 1, id); err != nil {
				t.Fatal(err)
			}
			if ok, err := st.AcquireCampaignLock(ctx, 1, "active-test", time.Minute); err != nil || !ok {
				t.Fatal(err)
			}
			active := httptest.NewRecorder()
			h.ServeHTTP(active, httptest.NewRequest("GET", "/ui/campaigns/1/devices-fragment", nil))
			if !strings.Contains(active.Body.String(), "do not reboot") || strings.Contains(active.Body.String(), "Reboot this router manually") || strings.Contains(active.Body.String(), `action="/ui/campaigns/1/resume"`) {
				t.Fatal(active.Body.String())
			}
			staleHeader := camp
			staleHeader.State = domain.CampaignCanary
			data, err := (&ui{Config: Config{Store: st}}).campaignDetailData(httptest.NewRequest("GET", "/ui/campaigns/1", nil), staleHeader)
			if err != nil || data.CanResume || len(data.Devices) != 1 || data.Devices[0].State == string(domain.CDAwaitingReboot) {
				t.Fatalf("stale header invited manual reboot: %+v %v", data, err)
			}
			if err := st.ReleaseCampaignLock(ctx, 1, "active-test"); err != nil {
				t.Fatal(err)
			}
			waiting := httptest.NewRecorder()
			h.ServeHTTP(waiting, httptest.NewRequest("GET", "/ui/campaigns/1/devices-fragment", nil))
			if !strings.Contains(waiting.Body.String(), "Reboot this router manually") {
				t.Fatal(waiting.Body.String())
			}
		}
		if !strings.Contains(body, "Back to device") || strings.Contains(body, "Check and install RouterOS") {
			t.Fatal(body)
		}
	}
}

func TestFirmwareFactsWithoutPackageCheck(t *testing.T) {
	h, st := testUI(t)
	ctx := context.Background()
	id, err := st.CreateDevice(ctx, domain.Device{Name: "router", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if err = st.UpdateDeviceFacts(ctx, id, domain.Device{OSVersion: "7.25.3", FirmwareCurrent: "7.25.2", FirmwareAvailable: "7.25.3"}); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/ui/devices/1?tab=update", nil))
	body := w.Body.String()
	if w.Code != 200 || !strings.Contains(body, "Refresh device facts") || !strings.Contains(body, "7.25.2 → 7.25.3 available") || strings.Contains(body, "<td>Latest") || strings.Contains(body, "up to date") {
		t.Fatal("missing local firmware or stale package verdict")
	}
}

type firmwareCheckSession struct {
	driver.Session
	offline bool
}

func (s *firmwareCheckSession) Dial(context.Context, domain.Device) (driver.Session, error) {
	return s, nil
}
func (s *firmwareCheckSession) Close() error                          { return nil }
func (s *firmwareCheckSession) DownloadInstall(context.Context) error { panic("unexpected install") }
func (s *firmwareCheckSession) UpgradeFirmware(context.Context) error {
	panic("unexpected firmware upgrade")
}
func (s *firmwareCheckSession) Facts(context.Context) (driver.Facts, error) {
	return driver.Facts{OSVersion: "7.25.3", FirmwareCurrent: "7.25.3", FirmwareUpgrade: "7.25.3"}, nil
}
func (s *firmwareCheckSession) CheckUpdate(context.Context, string) (driver.UpdateInfo, error) {
	if s.offline {
		return driver.UpdateInfo{}, fmt.Errorf("DNS <failure>")
	}
	return driver.UpdateInfo{Installed: "7.25.3", Latest: "7.25.4", Available: true, Channel: "stable", FirmwareCurrent: "7.25.3", FirmwareUpgrade: "7.25.3"}, nil
}

func TestManualFirmwareCheckFallback(t *testing.T) {
	_, st := testUI(t)
	ctx := context.Background()
	id, err := st.CreateDevice(ctx, domain.Device{Name: "router", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if err = st.RecordDeviceUpdateCheck(ctx, id, "7.25.2", "7.25.2", "stable", "7.25.2", "7.25.2", false); err != nil {
		t.Fatal(err)
	}
	s := &firmwareCheckSession{offline: true}
	h := chi.NewRouter()
	h.Mount("/ui", Handler(Config{Store: st, Engine: jobs.New(st, s, nil, slog.New(slog.DiscardHandler), 1), Sessions: fakeSessions{}}))
	for _, offline := range []bool{true, false} {
		s.offline = offline
		r := httptest.NewRequest("POST", "/ui/devices/1/update-check", nil)
		r.Header.Set("X-CSRF-Token", "csrf-test")
		r.Header.Set("HX-Request", "true")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		body := w.Body.String()
		if !strings.Contains(body, "device-versions") || !strings.Contains(body, "7.25.3") || strings.Contains(body, "7.25.2") {
			t.Fatalf("stale versions: %d %s", w.Code, body)
		}
		if offline {
			if w.Code != 502 || w.Header().Get("HX-Retarget") != "#tab-upd" || !strings.Contains(body, "DNS &lt;failure&gt;") || strings.Contains(body, "<td>Latest") {
				t.Fatal("failed lookup must refresh the tab with a visible error")
			}
		} else if w.Code != 200 || !strings.Contains(body, "Update RouterOS to 7.25.4") || strings.Contains(body, "Update check failed") {
			t.Fatal("missing new package offer")
		}
	}
}

func TestFirmwareHistoricalRows(t *testing.T) {
	h, st := testUI(t)
	ctx := context.Background()
	id, err := st.CreateDevice(ctx, domain.Device{Name: "router", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"7.25", "7.26"} {
		if err := st.RecordDeviceUpdateCheck(ctx, id, "7.25", "7.25", "stable", "7.25", target, false); err != nil {
			t.Fatal(err)
		}
		if err := st.UpdateDeviceFacts(ctx, id, domain.Device{OSVersion: "7.26"}); err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/ui/devices/1/update-fragment", nil))
		body := w.Body.String()
		if w.Code != 200 || strings.Count(body, "Last known</span> 7.25") != 2 || strings.Contains(body, "firmware_target") || strings.Contains(body, "matches bundled firmware") || strings.Contains(body, "Check now to read firmware availability") {
			t.Fatal(body)
		}
	}
}
