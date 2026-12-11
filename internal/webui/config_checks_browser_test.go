//go:build browser

package webui

import (
	"context"
	"fmt"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/jobs"
	"github.com/BlackVS/gonetik/internal/snapshot"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/chromedp/chromedp"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
)

func TestBrowserConfigChecks(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			ctx, base := browserOpen(t, width, 1000, "/ui/security/config-checks", func(s *sqlite.Store) {
				c := context.Background()
				id, err := s.CreateDevice(c, domain.Device{Name: "needs-attention", Address: "192.0.2.10", OSVersion: "7.24.2"})
				if err != nil {
					t.Fatal(err)
				}
				if _, err = s.CreateDevice(c, domain.Device{Name: "not-yet-checked", Address: "192.0.2.11"}); err != nil {
					t.Fatal(err)
				}
				if err = s.UpdateDeviceFacts(c, id, domain.Device{OSVersion: "7.24.2"}); err != nil {
					t.Fatal(err)
				}
				body := "/ip service\nset telnet disabled=no\n"
				if _, err = s.InsertSnapshot(c, domain.ConfigSnapshot{DeviceID: id, SHA256: "browser", OSVersion: "7.24.2", Reason: domain.ReasonManual}, snapshot.Compress(body), snapshot.Compress(body)); err != nil {
					t.Fatal(err)
				}
				e := jobs.New(s, nil, nil, slog.New(slog.DiscardHandler), 1)
				if _, err = e.RecordConfigCheck(c, id); err != nil {
					t.Fatal(err)
				}
				if _, err = s.InsertSnapshot(c, domain.ConfigSnapshot{DeviceID: 2, SHA256: "versionless", Sensitive: true, Reason: domain.ReasonManual}, snapshot.Compress(body), snapshot.Compress(body)); err != nil {
					t.Fatal(err)
				}
				if _, err = e.RecordConfigCheck(c, 2); err == nil {
					t.Fatal("missing version accepted")
				}
			})
			check := func(script string) {
				t.Helper()
				if err := chromedp.Run(ctx, chromedp.Poll(script, nil)); err != nil {
					t.Fatal(err)
				}
			}
			check(`document.querySelector('h1').textContent==='Config checks' && document.querySelectorAll('.security-filters .tile').length===5 && document.documentElement.scrollWidth<=innerWidth`)
			if _, err := chromedp.RunResponse(ctx, chromedp.Click(`.tile[href$="filter=high"]`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			check(`document.querySelector('.tile[aria-current="page"]').getAttribute('href').endsWith('filter=high') && document.querySelectorAll('table tbody tr').length===1`)
			if dir := os.Getenv("GONETIK_SCREENSHOT_DIR"); dir != "" {
				var png []byte
				if err := chromedp.Run(ctx, chromedp.FullScreenshot(&png, 90)); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("config-checks-%d.png", width)), png, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := chromedp.RunResponse(ctx, chromedp.Click(`table a[href^="/ui/security/config-checks/1"]`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			check(`document.body.textContent.includes('insecure service') && document.querySelector('a[href="/ui/security/config-checks?filter=high&page=1"]').textContent.includes('Back') && document.documentElement.scrollWidth<=innerWidth`)
			if err := chromedp.Run(ctx, chromedp.Click(`form[action*="/run"] button`, chromedp.ByQuery), chromedp.WaitVisible(`dialog[open]`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			check(`document.querySelector('dialog[open]').textContent.includes('does not contact or modify the router')`)
			if err := chromedp.Run(ctx, chromedp.Click(`dialog[open] button[type=submit]`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			check(`location.pathname==='/ui/security/config-checks/1' && location.search.includes('filter=high') && document.querySelector('#flash').textContent.includes('is queued or already pending')`)

			if err := chromedp.Run(ctx, chromedp.Navigate(base+"/ui/devices/1?tab=audit"), chromedp.WaitVisible(`h1`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			check(`location.pathname==='/ui/security/config-checks/1' && document.querySelector('h1').textContent.includes('needs-attention')`)
			if err := chromedp.Run(ctx, chromedp.Navigate(base+"/ui/security/config-checks/2"), chromedp.WaitVisible(`.config-check-recovery`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			check(`document.body.textContent.includes('matching the current recorded RouterOS version is required') && document.querySelector('.config-check-actions button').disabled && document.querySelector('.config-check-recovery').textContent.includes('export mode and saved targets') && document.documentElement.scrollWidth<=innerWidth`)
			if dir := os.Getenv("GONETIK_SCREENSHOT_DIR"); dir != "" {
				var png []byte
				if err := chromedp.Run(ctx, chromedp.FullScreenshot(&png, 90)); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("config-check-detail-%d.png", width)), png, 0600); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
