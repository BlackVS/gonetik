//go:build browser

package webui

import (
	"context"
	"fmt"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestBrowserDashboardCopyEvidence(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			h, db := backupCoverageUI(t)
			seedDashboardCopies(t, db)
			srv := httptest.NewServer(h)
			defer srv.Close()
			alloc, cancel := chromedp.NewExecAllocator(context.Background(), append(chromedp.DefaultExecAllocatorOptions[:], chromedp.NoSandbox)...)
			defer cancel()
			ctx, cancel := chromedp.NewContext(alloc)
			defer cancel()
			ctx, cancel = context.WithTimeout(ctx, 45*time.Second)
			defer cancel()
			if err := chromedp.Run(ctx, chromedp.EmulateViewport(width, 1000), chromedp.Navigate(srv.URL+"/ui/"), chromedp.WaitVisible(`#backup-coverage table`, chromedp.ByQuery),
				chromedp.Poll(`!document.querySelector('details[open]') && document.body.innerText.includes('Inspection complete') && !document.body.innerText.includes('Verified COMPLIANCE until')`, nil),
				chromedp.Focus(`[data-coverage-device="3"] summary`, chromedp.ByQuery), chromedp.KeyEvent(kb.Enter),
				chromedp.Poll(`document.querySelector('[data-coverage-details="3"]').open && document.body.innerText.includes('Verified COMPLIANCE until') && document.documentElement.scrollWidth<=innerWidth`, nil)); err != nil {
				t.Fatal(err)
			}
			if dir := os.Getenv("GONETIK_COVERAGE_SCREENSHOTS"); dir != "" {
				var png []byte
				if err := chromedp.Run(ctx, chromedp.FullScreenshot(&png, 90)); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("copy-coverage-%d.png", width)), png, 0600); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
