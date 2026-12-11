//go:build browser

package webui

import (
	"context"
	"fmt"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/chromedp/chromedp"
	"os"
	"path/filepath"
	"testing"
)

func TestBrowserSecurityRefreshConfirmation(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			var st *sqlite.Store
			ctx, base := browserOpen(t, width, 900, "/ui/security?filter=affected", func(s *sqlite.Store) { st = s })
			button := `form[action="/ui/security/refresh"] button`
			if err := chromedp.Run(ctx, chromedp.Click(button, chromedp.ByQuery), chromedp.WaitVisible(`dialog[open]`, chromedp.ByQuery), chromedp.Poll(`document.querySelector('dialog[open]').textContent.includes('No router is contacted')`, nil), chromedp.Click(`dialog[open] button[type=button]`, chromedp.ByQuery), chromedp.WaitNotPresent(`dialog[open]`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			run, err := st.LatestSecurityRefresh(context.Background())
			if err != nil || run != nil {
				t.Fatal("cancel queued work")
			}
			confirmBrowserAction(t, ctx, chromedp.Click(button, chromedp.ByQuery))
			if err := chromedp.Run(ctx, chromedp.WaitVisible(`#flash .banner-ok`, chromedp.ByQuery), chromedp.Poll(`location.pathname==='/ui/security' && document.body.textContent.includes('Latest manual source refresh') && !document.querySelector('dialog[open]')`, nil), chromedp.Poll(`document.documentElement.scrollWidth<=innerWidth+1`, nil)); err != nil {
				t.Fatal(err)
			}
			run, err = st.LatestSecurityRefresh(context.Background())
			if err != nil || run == nil {
				t.Fatal("confirmation did not queue")
			}
			if dir := os.Getenv("GONETIK_VISUAL_EVIDENCE"); dir != "" {
				var png []byte
				if err := chromedp.Run(ctx, chromedp.FullScreenshot(&png, 90)); err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(dir, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("security-refresh-%d.png", width)), png, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := chromedp.Run(ctx, chromedp.Navigate(fmt.Sprintf("%s/ui/jobs/runs/%d", base, run.ID)), chromedp.WaitVisible(`.run-details`, chromedp.ByQuery), chromedp.Poll(`document.body.textContent.includes('Public Security sources') && document.body.textContent.includes('No completed result yet.')`, nil)); err != nil {
				t.Fatal(err)
			}
		})
	}
}
