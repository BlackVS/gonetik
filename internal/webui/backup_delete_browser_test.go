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

func TestBrowserBackupDelete(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			ctx, _ := browserOpen(t, width, 1000, "/ui/devices/1", func(s *sqlite.Store) {
				c := context.Background()
				id, err := s.CreateDevice(c, domain.Device{Name: "fixture", Address: "192.0.2.1"})
				if err != nil {
					t.Fatal(err)
				}
				if _, err = s.InsertSnapshot(c, domain.ConfigSnapshot{DeviceID: id}, []byte{1}, []byte{2}); err != nil {
					t.Fatal(err)
				}
				if _, err = s.InsertBinaryBackup(c, domain.BinaryBackup{DeviceID: id, BlobID: "fixture"}, "", nil); err != nil {
					t.Fatal(err)
				}
			})
			for _, kind := range []string{"snapshots", "binary-backups"} {
				if err := chromedp.Run(ctx, chromedp.Poll(`document.readyState === "complete"`, nil)); err != nil {
					t.Fatal(err)
				}
				if kind == "binary-backups" {
					if err := chromedp.Run(ctx, chromedp.Click(`#tabbtn-bin`, chromedp.ByQuery), chromedp.Poll(`!document.querySelector('#tab-bin.htmx-request') && !document.querySelector('.htmx-settling')`, nil)); err != nil {
						t.Fatal(err)
					}
				}
				selector := fmt.Sprintf(`form[action="/ui/devices/1/%s/1/delete"] button`, kind)
				protection := fmt.Sprintf(`form[action="/ui/devices/1/%s/1/protection"] button`, kind)
				for _, protect := range []bool{true, false} {
					t.Logf("protection flow kind=%s protect=%t", kind, protect)
					if err := chromedp.Run(ctx, chromedp.Focus(protection, chromedp.ByQuery), chromedp.KeyEvent(kb.Enter), chromedp.WaitVisible(`dialog[open] button[type=submit]`, chromedp.ByQuery), chromedp.Poll(`!document.querySelector('.htmx-settling')`, nil)); err != nil {
						t.Fatal(err)
					}
					if _, err := chromedp.RunResponse(ctx, chromedp.Focus(`dialog[open] button[type=submit]`, chromedp.ByQuery), chromedp.KeyEvent(kb.Enter)); err != nil {
						t.Fatal(err)
					}
					if kind == "binary-backups" {
						if err := chromedp.Run(ctx, chromedp.Poll(`document.querySelector('#tabbtn-bin').getAttribute('aria-selected') === 'true' && !document.querySelector('#tab-bin').classList.contains('hidden') && !document.querySelector('#tab-bin.htmx-request') && !document.querySelector('.htmx-settling')`, nil)); err != nil {
							t.Fatal(err)
						}
					}
					if err := chromedp.Run(ctx, chromedp.Poll(fmt.Sprintf(`document.querySelector(%q).disabled === %t`, selector, protect), nil)); err != nil {
						t.Fatal(err)
					}
				}
				if err := chromedp.Run(ctx, chromedp.Focus(selector, chromedp.ByQuery), chromedp.KeyEvent(kb.Enter), chromedp.WaitVisible(`dialog[open] input[name=confirm_text]`, chromedp.ByQuery), chromedp.Poll(`document.querySelector('dialog[open]').textContent.includes('fixture') && document.querySelector('dialog[open] button[type=submit]').disabled`, nil), chromedp.Click(`dialog[open] button[type=button]`, chromedp.ByQuery), chromedp.WaitNotPresent(`dialog[open]`, chromedp.ByQuery)); err != nil {
					t.Fatal(err)
				}
				if err := chromedp.Run(ctx, chromedp.Focus(selector, chromedp.ByQuery), chromedp.KeyEvent(kb.Enter), chromedp.WaitVisible(`dialog[open] input[name=confirm_text]`, chromedp.ByQuery), chromedp.Poll(`!document.querySelector('.htmx-settling')`, nil), chromedp.SendKeys(`dialog[open] input[name=confirm_text]`, "delete 1", chromedp.ByQuery), chromedp.Poll(`!document.querySelector('dialog[open] button[type=submit]').disabled`, nil)); err != nil {
					t.Fatal(err)
				}
				if dir := os.Getenv("GONETIK_SCREENSHOT_DIR"); dir != "" {
					var png []byte
					if err := chromedp.Run(ctx, chromedp.FullScreenshot(&png, 90)); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("delete-%s-%d.png", kind, width)), png, 0600); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := chromedp.RunResponse(ctx, chromedp.Focus(`dialog[open] button[type=submit]`, chromedp.ByQuery), chromedp.KeyEvent(kb.Enter)); err != nil {
					t.Fatal(err)
				}
				if kind == "binary-backups" {
					if err := chromedp.Run(ctx, chromedp.Poll(`document.querySelector('#tabbtn-bin').getAttribute('aria-selected') === 'true' && !document.querySelector('#tab-bin').classList.contains('hidden') && !document.querySelector('#tab-bin.htmx-request') && !document.querySelector('.htmx-settling')`, nil)); err != nil {
						t.Fatal(err)
					}
				}
				if err := chromedp.Run(ctx, chromedp.WaitNotPresent(selector, chromedp.ByQuery)); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
