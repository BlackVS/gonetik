//go:build browser

package webui

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/retention"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/chromedp/chromedp"
)

func TestBrowserRetentionDraft(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			var store *sqlite.Store
			var deviceID int64
			ctx, base := browserOpen(t, width, 900, "/ui/admin/retention", func(s *sqlite.Store) {
				store = s
				dev, err := s.CreateDevice(context.Background(), domain.Device{Name: "fixture", Address: "x"})
				if err != nil {
					t.Fatal(err)
				}
				deviceID = dev
				for i := 0; i < 3; i++ {
					if _, err := s.InsertSnapshot(context.Background(), domain.ConfigSnapshot{DeviceID: dev, SHA256: "fixture"}, []byte{1}, []byte{2}); err != nil {
						t.Fatal(err)
					}
				}
			})
			var summary string
			if err := chromedp.Run(ctx,
				chromedp.SetValue(`input[name="keep_last"]`, "1", chromedp.ByQuery),
				chromedp.Click(`button[value="preview"]`, chromedp.ByQuery),
				chromedp.Text(`#retention-summary`, &summary, chromedp.ByQuery, chromedp.NodeVisible),
			); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(summary, "1 keep") || !strings.Contains(summary, "2 would delete") {
				t.Fatal(summary)
			}
			var count int
			var fits bool
			if err := chromedp.Run(ctx,
				chromedp.Evaluate(`document.querySelectorAll('h1').length`, &count),
				chromedp.Evaluate(`document.documentElement.scrollWidth <= window.innerWidth`, &fits),
			); err != nil {
				t.Fatal(err)
			}
			if count != 1 || !fits {
				t.Fatalf("nested or overflowing page: headings=%d fits=%t", count, fits)
			}
			// Optional visual artifacts for the desktop/mobile inspection.
			if dir := os.Getenv("GONETIK_SCREENSHOT_DIR"); dir != "" {
				var png []byte
				if err := chromedp.Run(ctx, chromedp.FullScreenshot(&png, 100)); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("retention-%d.png", width)), png, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := chromedp.Run(ctx,
				// Wait for htmx to finish settling the replacement form before
				// submitting it again; text appears before its controls are ready.
				chromedp.Poll(`!document.querySelector('.htmx-settling, .htmx-request')`, nil),
				chromedp.Click(`button[value="save"]`, chromedp.ByQuery),
				chromedp.WaitVisible(`#flash .banner-ok`, chromedp.ByQuery),
				chromedp.Navigate(base+"/ui/admin/retention"),
				chromedp.WaitVisible(`#retention-form`, chromedp.ByQuery),
			); err != nil {
				t.Fatal(err)
			}
			var revision string
			if err := chromedp.Run(ctx, chromedp.Value(`input[name="revision"]`, &revision, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			if revision != "1" {
				t.Fatalf("saved revision=%s", revision)
			}
			// A second editor saves while this page remains on revision one.
			if _, err := store.SaveRetentionDraft(context.Background(), retention.Policy{KeepLast: 4, Timezone: "UTC"}, 1, "other-editor"); err != nil {
				t.Fatal(err)
			}
			var banner string
			if err := chromedp.Run(ctx,
				chromedp.Click(`button[value="save"]`, chromedp.ByQuery),
				chromedp.Text(`#flash .banner-error`, &banner, chromedp.ByQuery, chromedp.NodeVisible),
			); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(banner, "another session") {
				t.Fatal(banner)
			}
			// Each error banner starts revealFlash's smooth scroll to the top.
			// Wait before locating Preview so it cannot move between Chrome
			// measuring the button and dispatching the pointer event.
			if err := chromedp.Run(ctx,
				chromedp.Poll(`window.scrollY === 0`, nil),
				chromedp.SetValue(`input[name="timezone"]`, "Not/AZone", chromedp.ByQuery),
				chromedp.Click(`button[value="preview"]`, chromedp.ByQuery),
				chromedp.WaitVisible(`#flash .banner-error`, chromedp.ByQuery),
				chromedp.Poll(`document.querySelector('#flash').textContent.includes('explicit timezone')`, nil),
			); err != nil {
				t.Fatal(err)
			}
			plan, err := store.CreateChangePlan(context.Background(), domain.ChangePlan{Title: "stale fixture", Script: "x"}, []int64{deviceID})
			if err != nil {
				t.Fatal(err)
			}
			if err := store.SetChangePlanDeviceResult(context.Background(), plan, deviceID, domain.ChangeDevApplied, 9999, 0, "", ""); err != nil {
				t.Fatal(err)
			}
			if err := chromedp.Run(ctx,
				chromedp.Poll(`window.scrollY === 0`, nil),
				chromedp.SetValue(`input[name="timezone"]`, "UTC", chromedp.ByQuery),
				chromedp.Click(`button[value="preview"]`, chromedp.ByQuery),
				chromedp.WaitVisible(`#retention-error`, chromedp.ByQuery),
				chromedp.Poll(`document.querySelector('#page').textContent.includes('Backup is missing') && !document.querySelector('#retention-summary')`, nil),
			); err != nil {
				t.Fatal(err)
			}
		})
	}
}
