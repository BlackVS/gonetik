//go:build browser

package webui

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/chromedp/chromedp"
)

func TestBrowserSecurityApplicabilityPresentation(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			ctx, _ := browserOpen(t, width, 900, "/ui/security/devices/1", func(st *sqlite.Store) { seedSecurityPresentation(t, st) })
			if err := chromedp.Run(ctx,
				chromedp.Poll(`(()=>{const rows=[...document.querySelectorAll('table.grid tbody tr')];return rows.length===4 && rows[0].textContent.includes('TLS server impersonation') && document.querySelectorAll('table.grid .pill-bad').length===1 && document.querySelectorAll('table.grid .pill-busy').length===3 && !document.body.textContent.includes('CVE-2026-86060')})()`, nil),
				chromedp.Click(`table.grid tbody tr:nth-child(2) .security-evidence-panel > summary`, chromedp.ByQuery),
				chromedp.Poll(`document.querySelector('table.grid tbody tr:nth-child(2)').textContent.includes('Neither representation is selected') && !window.unsafeFeed && document.documentElement.scrollWidth<=innerWidth`, nil),
				chromedp.Click(`table.grid tbody tr:nth-child(2) .security-evidence-panel section details > summary`, chromedp.ByQuery),
				chromedp.Poll(`document.querySelector('table.grid tbody tr:nth-child(2) section details[open]').textContent.includes('7.25.1') && document.documentElement.scrollWidth<=innerWidth`, nil),
				chromedp.ActionFunc(func(ctx context.Context) error {
					dir := os.Getenv("GONETIK_SCREENSHOT_DIR")
					if dir == "" {
						return nil
					}
					var b []byte
					if err := chromedp.Run(ctx, chromedp.FullScreenshot(&b, 90)); err != nil {
						return err
					}
					return os.WriteFile(filepath.Join(dir, fmt.Sprintf("security-applicability-%d.png", width)), b, 0600)
				}),
			); err != nil {
				t.Fatal(err)
			}
		})
	}
}
