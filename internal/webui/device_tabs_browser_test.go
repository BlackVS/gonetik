//go:build browser

package webui

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
)

func TestBrowserDeviceTabs(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			ctx, _ := browserOpen(t, width, 1000, "/ui/devices/1", func(s *sqlite.Store) {
				if _, err := s.CreateDevice(context.Background(), domain.Device{Name: "fixture", Address: "192.0.2.1"}); err != nil {
					t.Fatal(err)
				}
				if err := s.UpdateDeviceFacts(context.Background(), 1, domain.Device{OSVersion: "7.25.3", FirmwareCurrent: "7.25.3", FirmwareAvailable: "7.25.3"}); err != nil {
					t.Fatal(err)
				}
			})
			check := func(js string) {
				t.Helper()
				var ok bool
				if err := chromedp.Run(ctx, chromedp.Evaluate(js, &ok)); err != nil {
					t.Fatal(err)
				}
				if !ok {
					t.Fatalf("tab check failed: %s", js)
				}
			}
			check(`document.documentElement.scrollWidth <= innerWidth && [...document.querySelectorAll('.device-data [role=tab]')].every(t=>{const r=t.getBoundingClientRect();return r.left>=0 && r.right<=innerWidth})`)
			check(`!document.querySelector('#tabbtn-audit') && !!document.querySelector('a[href="/ui/security/config-checks/1"]')`)
			if err := chromedp.Run(ctx,
				chromedp.Focus(`#tabbtn-snap`, chromedp.ByQuery),
				chromedp.KeyEvent(kb.End),
			); err != nil {
				t.Fatal(err)
			}
			if registerEventRoutes != nil {
				check(`document.activeElement.id==='tabbtn-logs' && !document.querySelector('#tab-logs').classList.contains('hidden') && location.search.includes('tab=logs')`)
				if err := chromedp.Run(ctx, chromedp.KeyEvent(kb.ArrowLeft)); err != nil {
					t.Fatal(err)
				}
			} else {
				check(`!document.querySelector('#tabbtn-logs') && !document.querySelector('#tab-logs')`)
			}
			if hasCapability("configuration.changes") {
				if err := chromedp.Run(ctx,
					chromedp.Poll(`document.activeElement.id==='tabbtn-certificates' && !document.querySelector('#tab-certificates').classList.contains('hidden') && location.search.includes('tab=certificates')`, nil),
					chromedp.KeyEvent(kb.ArrowLeft),
				); err != nil {
					t.Fatal(err)
				}
			}
			if err := chromedp.Run(ctx,
				chromedp.Poll(`document.activeElement.id==='tabbtn-dns' && !document.querySelector('#tab-dns').classList.contains('hidden') && location.search.includes('tab=dns')`, nil),
				chromedp.KeyEvent(kb.ArrowLeft),
				chromedp.Poll(`document.querySelector('#tab-upd').textContent.includes('Check now')`, nil),
			); err != nil {
				t.Fatal(err)
			}
			check("document.querySelector('#tab-upd').textContent.includes('matches bundled firmware') && document.querySelector('#device-versions').textContent.includes('7.25.3') && document.querySelector('form[action$=\"/check\"] button').textContent==='Refresh device facts'")
			check(`document.activeElement.id==='tabbtn-upd' && document.querySelector('#tabbtn-upd').getAttribute('aria-selected')==='true' && document.querySelectorAll('.device-data [role=tab][tabindex="0"]').length===1 && !document.querySelector('#tab-upd').classList.contains('hidden') && document.querySelector('#tab-snap').classList.contains('hidden')`)
			if dir := os.Getenv("GONETIK_SCREENSHOT_DIR"); dir != "" {
				var png []byte
				if err := chromedp.Run(ctx, chromedp.FullScreenshot(&png, 90)); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("device-tabs-%d.png", width)), png, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := chromedp.Run(ctx, chromedp.KeyEvent(kb.Home), chromedp.KeyEvent(kb.ArrowRight)); err != nil {
				t.Fatal(err)
			}
			check(`document.activeElement.id==='tabbtn-bin' && !document.querySelector('#tab-bin').classList.contains('hidden')`)
			if err := chromedp.Run(ctx, chromedp.KeyEvent(kb.ArrowLeft), chromedp.Click(`#tabbtn-upd`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			check(`document.querySelector('#tabbtn-upd').classList.contains('active') && document.documentElement.scrollWidth<=innerWidth`)
			if err := chromedp.Run(ctx, chromedp.Click(`#tabbtn-upd`, chromedp.ByQuery), chromedp.WaitVisible(`#update-channel-help`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			check(`(()=>{const form=document.querySelector('form[action$="/update-check"]');const help=document.getElementById('update-channel-help');return form.getBoundingClientRect().bottom<=help.getBoundingClientRect().top && !form.querySelector('select') && !!form.querySelector('button') && document.documentElement.scrollWidth<=innerWidth})()`)
			if dir := os.Getenv("GONETIK_SCREENSHOT_DIR"); dir != "" {
				var png []byte
				if err := chromedp.Run(ctx, chromedp.FullScreenshot(&png, 90)); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("update-controls-%d.png", width)), png, 0600); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
