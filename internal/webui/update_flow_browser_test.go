//go:build browser

package webui

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
)

func TestBrowserBoardlessUpdate(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			ctx, _ := browserOpen(t, width, 844, "/ui/devices/1?tab=update", func(st *sqlite.Store) {
				id, err := st.CreateDevice(t.Context(), domain.Device{Name: "guest", Address: "192.0.2.1"})
				if err != nil {
					t.Fatal(err)
				}
				if err := st.RecordDeviceFacts(t.Context(), id, domain.Device{Board: "x86 QEMU", Arch: "x86_64", OSVersion: "7.24.2"}, true); err != nil {
					t.Fatal(err)
				}
				if err := st.RecordDeviceUpdateCheck(t.Context(), id, "7.24.2", "7.25.3", "stable", "", "", true); err != nil {
					t.Fatal(err)
				}
			})
			var ok bool
			if err := chromedp.Run(ctx,
				chromedp.WaitVisible(`#tab-upd input[name=check_config_after_update]`, chromedp.ByQuery),
				chromedp.Evaluate(`!document.querySelector('[name=upgrade_firmware], [name=firmware_target]') &&
					document.documentElement.scrollWidth <= innerWidth`, &ok),
			); err != nil || !ok {
				t.Fatalf("unexpected firmware option or overflow: %v", err)
			}
			if err := chromedp.Run(ctx,
				chromedp.Click(`#tab-upd form[action$="/update"] button`, chromedp.ByQuery),
				chromedp.WaitVisible(`dialog[open]`, chromedp.ByQuery),
				chromedp.Evaluate(`(() => {
					const text = document.querySelector('dialog[open]').textContent;
					return text.includes('RouterOS 7.25.3') && !text.includes('RouterBOARD');
				})()`, &ok),
			); err != nil || !ok {
				t.Fatalf("unexpected RouterOS confirmation: %v", err)
			}
		})
	}
}

func TestBrowserHistoricalFirmware(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			var st *sqlite.Store
			c := context.Background()
			ctx, base := browserOpen(t, width, 1000, "/ui/", func(s *sqlite.Store) {
				st = s
				id, err := s.CreateDevice(c, domain.Device{Name: "router", Address: "192.0.2.1"})
				if err != nil {
					t.Fatal(err)
				}
				if err = s.RecordDeviceUpdateCheck(c, id, "7.25", "7.25", "stable", "7.24", "7.25", false); err != nil {
					t.Fatal(err)
				}
			})
			if err := chromedp.Run(ctx, chromedp.Navigate(base+"/ui/devices/1"), chromedp.WaitReady("#device-versions [name=firmware_target]", chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			if err := st.UpdateDeviceFacts(c, 1, domain.Device{OSVersion: "7.25"}); err != nil {
				t.Fatal(err)
			}
			if err := chromedp.Run(ctx, chromedp.Click("#tabbtn-upd", chromedp.ByQuery),
				chromedp.Poll(`['#device-versions','#tab-upd'].every(s=>document.querySelector(s).textContent.includes('Last known 7.24')) && !document.querySelector('[name=firmware_target]') && document.documentElement.scrollWidth<=innerWidth`, nil)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestBrowserUpdateFlow(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			var store *sqlite.Store
			ctx, base := browserOpen(t, width, 1000, "/ui/", func(s *sqlite.Store) {
				store = s
				_, err := s.CreateDevice(context.Background(), domain.Device{Name: "router", Address: "192.0.2.1"})
				if err != nil {
					t.Fatal(err)
				}
			})
			// The shared update response must refresh Facts without a page reload.
			if err := chromedp.Run(ctx, chromedp.Navigate(base+"/ui/devices/1"), chromedp.WaitVisible(`#device-versions`, chromedp.ByQuery), chromedp.Poll(`!document.querySelector('#device-versions').textContent.includes('RouterBOARD')`, nil)); err != nil {
				t.Fatal(err)
			}
			if err := store.RecordDeviceUpdateCheck(context.Background(), 1, "7.25", "7.25.1", "stable", "7.2", "7.26", true); err != nil {
				t.Fatal(err)
			}
			if err := chromedp.Run(ctx, chromedp.Click(`#tabbtn-upd`, chromedp.ByQuery), chromedp.WaitVisible(`.facts button[aria-label="Update RouterBOARD firmware to 7.26"]`, chromedp.ByQuery)); err != nil {
				t.Fatal("Facts fragment refresh", err)
			}
			if err := chromedp.Run(ctx, chromedp.Evaluate(`document.querySelectorAll("#device-versions button").forEach(b => b.style.fontFamily = "monospace")`, nil), chromedp.Poll(`(() => {
                const buttons = [...document.querySelectorAll('#device-versions button')];
                if (buttons.length !== 2) return false;
                const [a, b] = buttons.map(x => x.getBoundingClientRect());
                return Math.abs(a.left - b.left) < 1 && Math.abs(a.width - b.width) < 1 && Math.abs(a.height - b.height) < 1 && a.height === 24 && b.top >= a.bottom && document.documentElement.scrollWidth <= innerWidth;
            })()`, nil)); err != nil {
				t.Fatal("Facts update buttons must share an action column", err)
			}
			if dir := os.Getenv("GONETIK_SCREENSHOT_DIR"); dir != "" {
				var png []byte
				if err := chromedp.Run(ctx, chromedp.FullScreenshot(&png, 90)); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("facts-actions-%d.png", width)), png, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := chromedp.Run(ctx,
				chromedp.Navigate(base+"/ui/devices/1"),
				chromedp.WaitVisible(`.facts button[aria-label="Update RouterOS to 7.25.1"]`, chromedp.ByQuery),
				chromedp.Poll(`document.documentElement.scrollWidth<=innerWidth && document.querySelectorAll('.facts form[action$="/update"]').length===2`, nil),
				chromedp.Click(`.facts button[aria-label="Update RouterOS to 7.25.1"]`, chromedp.ByQuery),
				chromedp.WaitVisible(`dialog[open]`, chromedp.ByQuery),
				chromedp.Poll(`document.querySelector('dialog[open]').textContent.includes('Creates a binary backup')`, nil),
			); err != nil {
				t.Fatal("Facts update confirmation", err)
			}
			if err := chromedp.Run(ctx,
				chromedp.Navigate(base+"/ui/devices/1?tab=wireguard"),
				chromedp.WaitVisible(`#tab-snap`, chromedp.ByQuery),
				chromedp.Poll(`document.readyState==='complete' && document.querySelector('#tabbtn-snap').getAttribute('aria-selected')==='true' && !document.querySelector('#tabbtn-wg') && !document.querySelector('#tab-wg') && !document.querySelector('nav a[href="/ui/firewall"]')`, nil),
				chromedp.Navigate(base+"/ui/"),
			); err != nil {
				t.Fatal("deferred navigation or legacy tab fallback", err)
			}
			if _, err := chromedp.RunResponse(ctx, chromedp.Click(`a.tile[href="/ui/devices?filter=updates"]`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			if _, err := chromedp.RunResponse(ctx, chromedp.Click(`a[href="/ui/devices/1?tab=update"]`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			if err := chromedp.Run(ctx, chromedp.WaitVisible(`#tab-upd form[action$="/update"] button`, chromedp.ByQuery), chromedp.Poll(`document.querySelector('#tabbtn-upd').getAttribute('aria-selected')==='true' && document.querySelector('#tab-snap').classList.contains('hidden')`, nil)); err != nil {
				t.Fatal(err)
			}
			if err := chromedp.Run(ctx, chromedp.Poll(`document.documentElement.scrollWidth<=innerWidth`, nil)); err != nil {
				t.Fatal("update options overflow the viewport", err)
			}
			if err := chromedp.Run(ctx, chromedp.Poll(`(() => {
                const input = document.querySelector('#tab-upd input[name="upgrade_firmware"]');
                const form = input.form, button = form.querySelector('button');
                const label = input.closest('label');
                const b = button.getBoundingClientRect(), l = label.getBoundingClientRect();
                const table = document.querySelector('#tab-upd table').getBoundingClientRect();
                if (b.top < table.bottom || Math.abs(b.left - table.left) > 2) return false;
                const firmware = document.querySelector('#tab-upd input[name="firmware_target"]').form.querySelector('button').getBoundingClientRect();
                if (firmware.top < form.getBoundingClientRect().bottom || Math.abs(firmware.left - table.left) > 2) return false;
                return innerWidth < 900 ? l.top >= b.bottom : Math.abs((b.top+b.bottom-l.top-l.bottom)/2) < 2;
            })()`, nil)); err != nil {
				t.Fatal("update action and firmware option are not aligned", err)
			}
			if dir := os.Getenv("GONETIK_SCREENSHOT_DIR"); dir != "" {
				var png []byte
				if err := chromedp.Run(ctx, chromedp.FullScreenshot(&png, 90)); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("update-options-%d.png", width)), png, 0600); err != nil {
					t.Fatal(err)
				}
			}
			// The same panel remains usable with OS-only availability or no updates.
			for _, state := range []struct {
				name, latest string
				available    bool
			}{
				{"os-only", "7.25.1", true}, {"current", "7.25", false},
			} {
				if err := store.RecordDeviceUpdateCheck(context.Background(), 1, "7.25", state.latest, "stable", "7.25", "7.25", state.available); err != nil {
					t.Fatal(err)
				}
				if err := chromedp.Run(ctx, chromedp.Navigate(base+"/ui/devices/1?tab=update"), chromedp.WaitVisible(`#tab-upd table`, chromedp.ByQuery), chromedp.Poll(`document.documentElement.scrollWidth<=innerWidth`, nil)); err != nil {
					t.Fatal(err)
				}
				var buttons int
				if err := chromedp.Run(ctx, chromedp.Evaluate(`document.querySelectorAll('#tab-upd form[action$="/update"] button').length`, &buttons)); err != nil {
					t.Fatal(err)
				}
				want := 0
				if state.available {
					want = 1
				}
				if buttons != want {
					t.Fatalf("%s: %d update buttons", state.name, buttons)
				}
				if dir := os.Getenv("GONETIK_SCREENSHOT_DIR"); dir != "" {
					var png []byte
					if err := chromedp.Run(ctx, chromedp.FullScreenshot(&png, 90)); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("update-%s-%d.png", state.name, width)), png, 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			// A current OS still exposes firmware-only activation from the saved check.
			if err := store.RecordDeviceUpdateCheck(context.Background(), 1, "7.25.1", "7.25.1", "stable", "7.25", "7.25.1", false); err != nil {
				t.Fatal(err)
			}
			step := func(name string, actions ...chromedp.Action) {
				t.Helper()
				stepCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
				defer cancel()
				if err := chromedp.Run(stepCtx, actions...); err != nil {
					var body string
					_ = chromedp.Run(ctx, chromedp.OuterHTML("body", &body, chromedp.ByQuery))
					t.Fatalf("%s: %v\n%s", name, err, body)
				}
			}
			step("reopen updates", chromedp.Navigate(base+"/ui/devices/1?tab=update"), chromedp.WaitReady(`input[name="firmware_target"]`, chromedp.ByQuery))
			step("finish page initialization", chromedp.Poll(`document.readyState==='complete' && !!window.htmx && !document.querySelector('.htmx-request')`, nil))
			step("open confirmation", chromedp.Focus(`.facts form[action$="/update"] button`, chromedp.ByQuery), chromedp.KeyEvent(kb.Enter), chromedp.WaitVisible(`dialog[open] button[type="submit"]`, chromedp.ByQuery))
			if _, err := chromedp.RunResponse(ctx, chromedp.Click(`dialog[open] button[type="submit"]`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			if err := chromedp.Run(ctx, chromedp.WaitVisible(`#campaign-devices`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			if _, err := store.SetCampaignState(context.Background(), 1, domain.CampaignPaused); err != nil {
				t.Fatal(err)
			}
			if err := store.SetCampaignDevice(context.Background(), 1, 1, domain.CDFirmware, "7.25.1", ""); err != nil {
				t.Fatal(err)
			}
			if err := store.SetCampaignDevice(context.Background(), 1, 1, domain.CDFailed, "7.25.1", "Reboot refused. Enable reboot for the dedicated service group."); err != nil {
				t.Fatal(err)
			}
			if err := chromedp.Run(ctx, chromedp.Poll(`!!document.querySelector('form[action$="/resume"]') && !document.querySelector('form[action$="/run"]') && document.body.textContent.includes('Reboot refused')`, nil), chromedp.Poll(`document.documentElement.scrollWidth<=innerWidth`, nil)); err != nil {
				t.Fatal(err)
			}
			if err := store.BeginCampaignFirmware(context.Background(), 1, 1, "7.25.1", "7.25.1"); err != nil {
				t.Fatal(err)
			}
			if err := store.AcknowledgeCampaignFirmware(context.Background(), 1, 1); err != nil {
				t.Fatal(err)
			}
			step("manual activation appears", chromedp.Poll(`document.body.textContent.includes('Awaiting manual reboot') && document.body.textContent.includes('was staged') && document.querySelector('form[action$="/resume"] button').textContent.includes('Verify reboot and continue')`, nil))
			step("verify confirmation", chromedp.Click(`form[action$="/resume"] button`, chromedp.ByQuery), chromedp.WaitVisible(`dialog[open]`, chromedp.ByQuery), chromedp.Poll(`document.querySelector('dialog[open]').textContent.includes('without repeating')`, nil))
			step("close confirmation", chromedp.KeyEvent(kb.Escape), chromedp.WaitNotPresent(`dialog[open]`, chromedp.ByQuery))
			if dir := os.Getenv("GONETIK_SCREENSHOT_DIR"); dir != "" {
				var png []byte
				if err := chromedp.Run(ctx, chromedp.FullScreenshot(&png, 90)); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("update-progress-%d.png", width)), png, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := chromedp.RunResponse(ctx, chromedp.Click(`a[href="/ui/devices/1?tab=update"]`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			if err := chromedp.Run(ctx, chromedp.WaitVisible(`#tab-upd`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
		})
	}
}
