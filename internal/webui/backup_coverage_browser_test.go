//go:build browser

package webui

import (
	"context"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
)

func TestBrowserBackupCoverage(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			h, db := backupCoverageUI(t)
			srv := httptest.NewServer(h)
			defer srv.Close()
			opts := append(chromedp.DefaultExecAllocatorOptions[:], chromedp.NoSandbox, chromedp.WindowSize(int(width), 900))
			alloc, cancel := chromedp.NewExecAllocator(context.Background(), opts...)
			defer cancel()
			ctx, cancel := chromedp.NewContext(alloc)
			defer cancel()
			ctx, cancel = context.WithTimeout(ctx, 45*time.Second)
			defer cancel()
			var text string
			var count int64
			var capture []byte
			var layoutOK bool
			var beforeRuns, afterRuns int
			if err := db.QueryRow(`SELECT count(*) FROM job_runs`).Scan(&beforeRuns); err != nil {
				t.Fatal(err)
			}
			if err := chromedp.Run(ctx, chromedp.EmulateViewport(width, 900), chromedp.Navigate(srv.URL+"/ui/"),
				chromedp.WaitVisible(`#backup-coverage table`, chromedp.ByQuery),
				chromedp.Text(`#backup-coverage`, &text, chromedp.ByQuery),
				chromedp.Evaluate(`document.querySelectorAll('[data-coverage-device]').length`, &count),
				chromedp.Evaluate(`(()=>{
 const left=document.querySelector('#dash-left'), panel=left.querySelector('.panel'), help=document.querySelector('#backup-age-help'), runs=document.querySelector('#w-runs');
 const p=panel.getBoundingClientRect(), h=help.getBoundingClientRect(), r=runs.getBoundingClientRect();
 const title=document.querySelector('#backup-coverage h2').getBoundingClientRect(), refresh=document.querySelector('#backup-coverage a[hx-get]').getBoundingClientRect();
 window.dashboardAge=left; window.dashboardRuns=runs;
 return h.top>=p.bottom && (innerWidth>900 ? Math.abs(p.top-r.top)<2 && refresh.left-title.right<40 : r.top>=h.bottom) && document.documentElement.scrollWidth<=innerWidth;
})()`, &layoutOK),
				chromedp.ScrollIntoView(`#backup-coverage`, chromedp.ByQuery), chromedp.FullScreenshot(&capture, 90)); err != nil {
				t.Fatal(err)
			}
			if !layoutOK {
				var dimensions string
				_ = chromedp.Run(ctx, chromedp.Evaluate(`JSON.stringify({width:innerWidth,scrollWidth:document.documentElement.scrollWidth,panel:document.querySelector('#dash-left .panel').getBoundingClientRect().toJSON(),help:document.querySelector('#backup-age-help').getBoundingClientRect().toJSON(),runs:document.querySelector('#w-runs').getBoundingClientRect().toJSON()})`, &dimensions))
				t.Fatalf("dashboard layout: %s", dimensions)
			}
			if count != 6 || !strings.Contains(strings.ToLower(text), "no scheduled success") || !strings.Contains(strings.ToLower(text), "overdue") {
				t.Fatalf("coverage DOM: %d %s", count, text)
			}
			if dir := os.Getenv("GONETIK_COVERAGE_SCREENSHOTS"); dir != "" {
				if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("coverage-%d.png", width)), capture, 0600); err != nil {
					t.Fatal(err)
				}
			}
			// A real htmx refresh must replace the table without nesting the page.
			if _, err := db.Exec(`UPDATE job_definitions SET enabled = 0`); err != nil {
				t.Fatal(err)
			}
			if err := chromedp.Run(ctx, chromedp.Click(`#backup-coverage a[hx-get]`, chromedp.ByQuery),
				chromedp.Poll(`Array.from(document.querySelectorAll('#backup-coverage .warn')).filter(x=>x.textContent==='No effective schedule').length===6`, nil),
				chromedp.Evaluate(`document.querySelectorAll('#backup-coverage table').length`, &count),
				chromedp.Evaluate(`window.dashboardAge===document.querySelector('#dash-left') && window.dashboardRuns===document.querySelector('#w-runs')`, &layoutOK)); err != nil {
				t.Fatal(err)
			}
			if err := db.QueryRow(`SELECT count(*) FROM job_runs`).Scan(&afterRuns); err != nil {
				t.Fatal(err)
			}
			if !layoutOK || beforeRuns != afterRuns {
				t.Fatal("coverage refresh replaced unrelated content or queued work")
			}
			if count != 1 {
				t.Fatal("coverage refresh nested tables")
			}
			for i := 0; i < 65; i++ {
				if _, err := db.Exec(`INSERT INTO job_runs (kind, state, queued_at) VALUES ('facts', 'queued', '2026-10-28T00:00:00Z')`); err != nil {
					t.Fatal(err)
				}
			}
			if err := chromedp.Run(ctx, chromedp.Click(`[data-coverage-device="5"] td:last-child a`, chromedp.ByQuery),
				chromedp.WaitVisible(`#w-jobs-runs #run-5`, chromedp.ByQuery), chromedp.Navigate(srv.URL+"/ui/")); err != nil {
				t.Fatal(err)
			}
			// Activate disclosure links by keyboard: opening Details can move mouse targets.
			// Keep real navigation to a plain snapshot, a definition and the binary inventory.
			if err := chromedp.Run(ctx, chromedp.Click(`[data-coverage-device="3"] summary`, chromedp.ByQuery), chromedp.Focus(`[data-coverage-device="3"] a[href^="/ui/snapshots/"]`, chromedp.ByQuery), chromedp.KeyEvent(kb.Enter),
				chromedp.WaitVisible(`pre.snapshot-config`, chromedp.ByQuery), chromedp.Text(`main`, &text, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(text, "Last checked") {
				t.Fatal("snapshot drill-down missing check metadata")
			}
			if err := chromedp.Run(ctx, chromedp.Navigate(srv.URL+"/ui/"), chromedp.Click(`[data-coverage-device="3"] summary`, chromedp.ByQuery), chromedp.Focus(`[data-coverage-device="3"] a[href^="/ui/jobs#"]`, chromedp.ByQuery), chromedp.KeyEvent(kb.Enter), chromedp.WaitVisible(`#job-2`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			if err := chromedp.Run(ctx, chromedp.Navigate(srv.URL+"/ui/"), chromedp.Click(`[data-coverage-device="6"] a`, chromedp.ByQuery),
				chromedp.Click(`#tabbtn-bin`, chromedp.ByQuery), chromedp.WaitVisible(`#tab-bin`, chromedp.ByQuery), chromedp.Text(`#tab-bin`, &text, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(text, "123") {
				t.Fatalf("binary inventory missing: %s", text)
			}
		})
	}
}
