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

func TestBrowserSecurityDecisionWorkflow(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			ctx, _ := browserOpen(t, width, 900, "/ui/security/devices/1", func(st *sqlite.Store) { seedSecurityPresentation(t, st) })
			selector := `form:has(input[name="cve"][value="CVE-2026-67279"])`
			if err := chromedp.Run(ctx,
				chromedp.Evaluate(`document.querySelector('`+selector+`').closest('details').open=true`, nil),
				chromedp.SetValue(selector+` select[name="verdict"]`, "not_applicable", chromedp.ByQuery),
				chromedp.Click(selector+` button`, chromedp.ByQuery),
				chromedp.WaitVisible(`dialog[open]`, chromedp.ByQuery),
				chromedp.Click(`dialog[open] button[type="submit"]`, chromedp.ByQuery),
				chromedp.WaitVisible(`//span[contains(.,"Operator: not applicable")]`, chromedp.BySearch),
				chromedp.Poll(`(()=>{const d=document.querySelector('.security-automatic-assessment');return d && !d.open && d.textContent.includes('Conflicting evidence') && !d.querySelector('.pill').checkVisibility()})()`, nil),
				chromedp.Poll(`document.documentElement.scrollWidth<=innerWidth`, nil),
				chromedp.ActionFunc(func(ctx context.Context) error {
					dir := os.Getenv("GONETIK_SCREENSHOT_DIR")
					if dir == "" {
						return nil
					}
					var b []byte
					if err := chromedp.Run(ctx, chromedp.FullScreenshot(&b, 90)); err != nil {
						return err
					}
					return os.WriteFile(filepath.Join(dir, fmt.Sprintf("security-decisions-%d.png", width)), b, 0600)
				}),
				chromedp.Click(`a[href="/ui/security/devices/1/decisions"]`, chromedp.ByQuery),
				chromedp.WaitVisible(`form[action$="/decisions/revoke"]`, chromedp.ByQuery),
				chromedp.Click(`form[action$="/decisions/revoke"] button`, chromedp.ByQuery),
				chromedp.WaitVisible(`dialog[open]`, chromedp.ByQuery),
				chromedp.Click(`dialog[open] button[type="submit"]`, chromedp.ByQuery),
				chromedp.WaitVisible(`//td[contains(.,"Revoked by operator")]`, chromedp.BySearch),
				chromedp.Poll(`document.documentElement.scrollWidth<=innerWidth`, nil),
			); err != nil {
				t.Fatal(err)
			}
		})
	}
}
