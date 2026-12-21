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
)

func TestBrowserDashboardFailedRuns(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			var deviceID int64
			ctx, _ := browserOpen(t, width, 1000, "/ui/", func(s *sqlite.Store) {
				id, err := s.CreateDevice(context.Background(), domain.Device{Name: "Fixture router", Address: "192.0.2.1"})
				if err != nil {
					t.Fatal(err)
				}
				deviceID = id
				for i := 0; i < 34; i++ {
					run, _, err := s.EnqueueRun(context.Background(), domain.JobFacts, id, 0)
					if err != nil {
						t.Fatal(err)
					}
					state := domain.JobFailed
					if i == 33 {
						state = domain.JobSucceeded
					}
					if err = s.FinishRun(context.Background(), run, state, "", "fixture error"); err != nil {
						t.Fatal(err)
					}
				}
			})
			screenshot := func(name string) {
				t.Helper()
				if dir := os.Getenv("GONETIK_SCREENSHOT_DIR"); dir != "" {
					var png []byte
					if err := chromedp.Run(ctx, chromedp.CaptureScreenshot(&png)); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%s-%d.png", name, width)), png, 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			devicePath := fmt.Sprintf("/ui/devices/%d", deviceID)
			checkDeviceLink := func(table string) {
				t.Helper()
				var href string
				var ok bool
				if err := chromedp.Run(ctx, chromedp.AttributeValue(table+" tbody tr td:nth-child(3) a", "href", &href, &ok, chromedp.ByQuery, chromedp.AtLeast(0))); err != nil || !ok || href != devicePath {
					t.Fatalf("%s device link = %q, want %q, err = %v", table, href, devicePath, err)
				}
			}
			checkDeviceLink("#w-runs")
			screenshot("failed-dashboard")
			if _, err := chromedp.RunResponse(ctx, chromedp.Click(`a.tile[href="/ui/jobs?filter=failed24h#run-history"]`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			if err := chromedp.Run(ctx, chromedp.WaitVisible(`#w-jobs-runs`, chromedp.ByQuery), chromedp.Poll(`document.querySelectorAll('#w-jobs-runs tbody tr').length===30 && [...document.querySelectorAll('#w-jobs-runs tbody tr td:nth-child(4)')].every(x=>x.textContent.trim()==='failed') && document.querySelector('#run-history').getAttribute('hx-get').includes('filter=failed24h')`, nil)); err != nil {
				t.Fatal(err)
			}
			checkDeviceLink("#w-jobs-runs")
			screenshot("failed-history")
			if err := chromedp.Run(ctx, chromedp.Evaluate(`window.failedRunsRefreshed=false; htmx.ajax('GET',document.querySelector('#run-history').getAttribute('hx-get'),{target:'#run-history',swap:'innerHTML'}).then(()=>window.failedRunsRefreshed=true)`, nil), chromedp.Poll(`window.failedRunsRefreshed===true`, nil)); err != nil {
				t.Fatal(err)
			}
			if err := chromedp.Run(ctx, chromedp.Poll(`document.querySelectorAll('#w-jobs-runs tbody tr').length===30 && [...document.querySelectorAll('#w-jobs-runs tbody tr td:nth-child(4)')].every(x=>x.textContent.trim()==='failed')`, nil)); err != nil {
				t.Fatal(err)
			}
			checkDeviceLink("#w-jobs-runs")
			if _, err := chromedp.RunResponse(ctx, chromedp.Click(`a[href*="page=2"][href*="filter=failed24h"]`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			if err := chromedp.Run(ctx, chromedp.Poll(`document.querySelectorAll('#w-jobs-runs tbody tr').length===3 && new URL(location.href).searchParams.get('filter')==='failed24h'`, nil)); err != nil {
				t.Fatal(err)
			}
			if _, err := chromedp.RunResponse(ctx, chromedp.Click(`a[href="/ui/jobs#run-history"]`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			if err := chromedp.Run(ctx, chromedp.Poll(`!new URL(location.href).searchParams.has('filter') && document.querySelector('#w-jobs-runs tbody').textContent.includes('succeeded')`, nil)); err != nil {
				t.Fatal(err)
			}
			if _, err := chromedp.RunResponse(ctx, chromedp.Click(`#w-jobs-runs tbody a[href="`+devicePath+`"]`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			var path string
			if err := chromedp.Run(ctx, chromedp.Evaluate("location.pathname", &path)); err != nil || path != devicePath {
				t.Fatalf("router navigation = %q, want %q, err = %v", path, devicePath, err)
			}
		})
	}
}
