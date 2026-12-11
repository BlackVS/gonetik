//go:build browser

package webui

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/retention"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/chromedp/chromedp"
)

func TestBrowserRetentionActivation(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			var store *sqlite.Store
			ctx, _ := browserOpen(t, width, 900, "/ui/admin/retention", func(s *sqlite.Store) {
				store = s
				dev, err := s.CreateDevice(context.Background(), domain.Device{Name: "fixture", Address: "unused"})
				if err != nil {
					t.Fatal(err)
				}
				for i := 0; i < 3; i++ {
					if _, err := s.InsertSnapshot(context.Background(), domain.ConfigSnapshot{DeviceID: dev}, []byte{1}, []byte{2}); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := s.SaveRetentionDraft(context.Background(), retention.Policy{KeepLast: 1, Timezone: "UTC"}, 0, "operator"); err != nil {
					t.Fatal(err)
				}
			})
			var summary string
			if err := chromedp.Run(ctx,
				chromedp.SetValue(`#retention-form input[name="keep_last"]`, "99", chromedp.ByQuery),
				chromedp.Click(`#retention-activate button`, chromedp.ByQuery),
				chromedp.WaitVisible(`#modal dialog`, chromedp.ByQuery),
				chromedp.Poll(`!document.querySelector(".htmx-settling, .htmx-request")`, nil),
				chromedp.Text(`#modal dialog`, &summary, chromedp.ByQuery),
			); err != nil {
				t.Fatal(err)
			}
			if dir := os.Getenv("GONETIK_SCREENSHOT_DIR"); dir != "" {
				var png []byte
				if err := chromedp.Run(ctx, chromedp.CaptureScreenshot(&png)); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("retention-confirm-%d.png", width)), png, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if !strings.Contains(summary, "last 1,") || !strings.Contains(summary, "1 keep, 2 would delete") {
				t.Fatal(summary)
			}
			if err := chromedp.Run(ctx,
				chromedp.SetValue(`#modal input[name="confirm_text"]`, "calendar retention", chromedp.ByQuery),
				chromedp.Click(`#modal button[type="submit"]`, chromedp.ByQuery),
				chromedp.WaitVisible(`#flash .banner-ok`, chromedp.ByQuery),
				chromedp.WaitReady(`#retention-activate input[name="selection_revision"][value="1"]`, chromedp.ByQuery),
				chromedp.Poll(`!document.querySelector('.htmx-settling, .htmx-request')`, nil),
			); err != nil {
				t.Fatal(err)
			}
			selected, err := store.GetRetentionSelection(context.Background())
			if err != nil || selected.Policy.KeepLast != 1 {
				t.Fatalf("unsaved values selected: %+v %v", selected, err)
			}
			var fits bool
			if err := chromedp.Run(ctx, chromedp.Evaluate(`document.documentElement.scrollWidth <= window.innerWidth && document.querySelectorAll('h1').length === 1`, &fits)); err != nil || !fits {
				t.Fatalf("page overflow/nesting: %t %v", fits, err)
			}
			if dir := os.Getenv("GONETIK_SCREENSHOT_DIR"); dir != "" {
				var png []byte
				if err := chromedp.Run(ctx, chromedp.FullScreenshot(&png, 100)); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("retention-active-%d.png", width)), png, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := chromedp.Run(ctx,
				chromedp.Click(`#retention-legacy button`, chromedp.ByQuery),
				chromedp.WaitVisible(`#modal dialog`, chromedp.ByQuery),
				chromedp.Poll(`!document.querySelector(".htmx-settling, .htmx-request")`, nil),
				chromedp.SetValue(`#modal input[name="confirm_text"]`, "legacy retention", chromedp.ByQuery),
				chromedp.Click(`#modal button[type="submit"]`, chromedp.ByQuery),
				chromedp.WaitReady(`#retention-activate input[name="selection_revision"][value="2"]`, chromedp.ByQuery),
				chromedp.Poll(`!document.querySelector('.htmx-settling, .htmx-request')`, nil),
				chromedp.Click(`#retention-activate button`, chromedp.ByQuery),
				chromedp.WaitVisible(`#modal dialog`, chromedp.ByQuery),
				chromedp.Poll(`!document.querySelector(".htmx-settling, .htmx-request")`, nil),
			); err != nil {
				t.Fatal(err)
			}
			// A save during the open confirmation makes its stored revision stale.
			if _, err := store.SaveRetentionDraft(context.Background(), retention.Policy{KeepLast: 4, Timezone: "UTC"}, 1, "other-editor"); err != nil {
				t.Fatal(err)
			}
			if err := chromedp.Run(ctx,
				chromedp.SetValue(`#modal input[name="confirm_text"]`, "calendar retention", chromedp.ByQuery),
				chromedp.Click(`#modal button[type="submit"]`, chromedp.ByQuery),
				chromedp.Poll(`!!document.querySelector("#flash .banner-error")`, nil, chromedp.WithPollingTimeout(5*time.Second)),
				chromedp.Poll(`document.querySelector('#flash').textContent.includes('changed during confirmation')`, nil, chromedp.WithPollingTimeout(5*time.Second)),
				chromedp.Poll(`!document.querySelector('dialog[open]') && (() => { const r=document.querySelector('#flash .banner-error').getBoundingClientRect(); return r.top >= 0 && r.bottom <= innerHeight && r.height > 0; })()`, nil, chromedp.WithPollingTimeout(5*time.Second)),
			); err != nil {
				var body string
				_ = chromedp.Run(ctx, chromedp.Evaluate(`document.body.innerText`, &body))
				t.Fatalf("confirmation error: %v; page: %s", err, body)
			}
			selected, err = store.GetRetentionSelection(context.Background())
			if err != nil || selected.Mode != "legacy" {
				t.Fatalf("stale confirmation selected %+v %v", selected, err)
			}
		})
	}
}
