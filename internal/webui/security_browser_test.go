//go:build browser

package webui

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/jobs"
	"github.com/BlackVS/gonetik/internal/securityfeed"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/chromedp/chromedp"
)

func TestBrowserSecurityWorkflow(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			ctx, base := browserOpen(t, width, 900, "/ui/", func(st *sqlite.Store) {
				c := context.Background()
				at := time.Now()
				for i := 0; i < 27; i++ {
					id, err := st.CreateDevice(c, domain.Device{Name: fmt.Sprintf("Router-%02d", i), Address: fmt.Sprintf("192.0.2.%d", i+1)})
					if err != nil {
						t.Fatal(err)
					}
					if err = st.UpdateDeviceFacts(c, id, domain.Device{OSVersion: "7.20"}); err != nil {
						t.Fatal(err)
					}
					conflicts, declined, unavailable := 0, 0, 0
					if i == 0 {
						conflicts = 1
					}
					if i == 1 {
						declined = 1
					}
					if i == 2 {
						unavailable = 1
					}
					report := jobs.DeviceSecurityReport{Unavailable: unavailable, TriageVersion: sqlite.SecurityTriageVersion, EvidenceClassified: true, DeviceID: id, Version: "7.20", VersionKnown: true, CheckedAt: at, Affected: 1, SourcesHealthy: true, Contextual: 33, Conflicts: conflicts, Declined: declined, Unassessed: 33 + conflicts + declined}
					if i == 26 {
						report.TriageVersion = 1
						report.SourcesHealthy = false
					}
					b, err := json.Marshal(report)
					if err != nil {
						t.Fatal(err)
					}
					if err = st.SaveSecurityCheck(c, id, "7.20", at, 1, report.Unassessed, conflicts, report.Declined, unavailable, report.SourcesHealthy, b); err != nil {
						t.Fatal(err)
					}
				}
				s := securityfeed.Snapshot{ParserVersion: securityfeed.ParserVersion("nvd"), Format: 1, Source: "nvd", FetchedAt: at, Records: []securityfeed.Record{{Source: "nvd", ID: "CVE-2099-10001", Title: "Synthetic advisory", URL: "https://example.test/advisory", Description: strings.Repeat("Long evidence ", 100) + "<script>window.unsafeFeed=true</script>", ApplicabilityComplete: false, Ranges: []securityfeed.VersionRange{{EndExcluding: "7.21"}}}}}
				body, err := json.Marshal(s)
				if err != nil {
					t.Fatal(err)
				}
				ok, err := st.ClaimSecurityFeed(c, "nvd", "seed", at, true)
				if err != nil || !ok {
					t.Fatal(err)
				}
				if err = st.FinishSecurityFeed(c, "nvd", "seed", at, body, ""); err != nil {
					t.Fatal(err)
				}
				s.Source = "cve-program"
				s.Records[0].Source = "cve-program"
				s.Records[0].ID = "CVE-2099-10002"
				body, err = json.Marshal(s)
				if err != nil {
					t.Fatal(err)
				}
				ok, err = st.ClaimSecurityFeed(c, s.Source, "seed", at, true)
				if err != nil || !ok {
					t.Fatalf("claim: %v %v", ok, err)
				}
				if err = st.FinishSecurityFeed(c, s.Source, "seed", at, body, ""); err != nil {
					t.Fatal(err)
				}

			})
			capture := func(name string) chromedp.Action {
				return chromedp.ActionFunc(func(ctx context.Context) error {
					dir := os.Getenv("GONETIK_SCREENSHOT_DIR")
					if dir == "" {
						return nil
					}
					var png []byte
					if err := chromedp.Run(ctx, chromedp.FullScreenshot(&png, 90)); err != nil {
						return err
					}
					return os.WriteFile(filepath.Join(dir, fmt.Sprintf("%s-%d.png", name, width)), png, 0600)
				})
			}
			follow := func(selector string) chromedp.Action {
				return chromedp.ActionFunc(func(ctx context.Context) error {
					_, err := chromedp.RunResponse(ctx, chromedp.Click(selector, chromedp.ByQuery))
					return err
				})
			}
			if err := chromedp.Run(ctx,
				chromedp.Poll(`document.querySelector('a.tile[href="/ui/security?filter=recheck"]').querySelector('.tile-n').textContent.trim()==='1'`, nil),
				follow(`a.tile[href="/ui/security?filter=recheck"]`),
				chromedp.WaitVisible(`nav[aria-label="Security filters"]`, chromedp.ByQuery),
				chromedp.Poll(`document.querySelector('.security-fleet-table tbody tr').textContent.includes('Router-26') && document.querySelector('.security-fleet-table .pill').textContent==='Needs recheck'`, nil),
				chromedp.Poll(`document.querySelector('.security-recheck').textContent.includes('Edit') && document.querySelectorAll('.security-filters [aria-current="page"]').length===1 && document.querySelector('.security-filters [aria-current="page"]').getAttribute('href').endsWith('filter=recheck')`, nil),
				chromedp.Poll(`document.documentElement.scrollWidth<=innerWidth && Array.from(document.querySelectorAll('.security-filters .tile, .security-recheck .btn')).every(e=>e.getBoundingClientRect().height>=(innerWidth<=900?44:28))`, nil),
				capture("security-recheck"),
				follow(`nav a[href="/ui/security?filter=unsupported"]`),
				chromedp.Poll(`location.search==='?filter=unsupported' && !document.querySelector('.security-recheck')`, nil),
				chromedp.WaitVisible(`nav[aria-label="Security filters"]`, chromedp.ByQuery),
				chromedp.Poll(`location.pathname==='/ui/security' && document.querySelectorAll('table.grid')[0].querySelectorAll('tbody tr').length===1 && document.body.textContent.includes('Router-01') && document.body.textContent.includes('33 contextual')`, nil),
				chromedp.Poll(`document.documentElement.scrollWidth<=innerWidth`, nil),
				capture("security-fleet"),
				follow(`nav a[href="/ui/security?filter=unavailable"]`),
				chromedp.Poll(`location.search==='?filter=unavailable' && document.querySelectorAll('table.grid')[0].querySelectorAll('tbody tr').length===1 && document.body.textContent.includes('Router-02')`, nil),
				follow(`nav a[href="/ui/security?filter=conflicts"]`),
				chromedp.Poll(`location.search==='?filter=conflicts' && document.querySelectorAll('table.grid')[0].querySelectorAll('tbody tr').length===1 && document.body.textContent.includes('Router-00')`, nil),
				chromedp.Navigate(base+"/ui/"),
				follow(`a.tile[href="/ui/security?filter=affected"]`),
				chromedp.WaitVisible(`h1`, chromedp.ByQuery),
				chromedp.Poll(`location.pathname==='/ui/security' && document.querySelectorAll('table.grid')[0].querySelectorAll('tbody tr').length===25`, nil),
				chromedp.Navigate(base+"/ui/security?filter=affected&page=2"),
				chromedp.Poll(`document.querySelectorAll('table.grid')[0].querySelectorAll('tbody tr').length===2`, nil),
				chromedp.Poll(`(()=>{const rows=document.querySelectorAll('.security-fleet-table tbody tr');return rows[0].cells[2].textContent.includes('Checked')&&!rows[0].querySelector('.pill')&&rows[1].cells[0].textContent.includes('Router-26')&&rows[1].querySelector('.pill').textContent==='Needs recheck'})()`, nil),
				chromedp.Poll(`document.querySelector('[aria-label="Security source status"]').textContent.includes('Cached evidence has not been processed by the current parser') && document.documentElement.scrollWidth<=innerWidth`, nil),
				capture("security-transition"),
				chromedp.Evaluate(`document.querySelectorAll('.table-wrap').forEach(el=>el.scrollLeft=el.scrollWidth)`, nil),
				capture("security-transition-scrolled"),
				chromedp.Navigate(base+"/ui/security/devices/1"),
				chromedp.WaitVisible(`details summary`, chromedp.ByQuery),
				chromedp.Click(`details summary`, chromedp.ByQuery),
				chromedp.Poll(`document.body.textContent.includes('1 with unsupported conditions') && document.body.textContent.includes('Structured applicability needs assessment') && !window.unsafeFeed && document.documentElement.scrollWidth<=innerWidth && document.querySelector('.security-evidence-panel').getBoundingClientRect().width>=280`, nil),
			); err != nil {
				t.Fatal(err)
			}
			if dir := os.Getenv("GONETIK_SCREENSHOT_DIR"); dir != "" {
				var png []byte
				if err := chromedp.Run(ctx, chromedp.FullScreenshot(&png, 90)); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("security-%d.png", width)), png, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := chromedp.Run(ctx,
				chromedp.Navigate(base+"/ui/jobs"),
				chromedp.Click(`[data-open-dialog="new-job"]`, chromedp.ByQuery),
				chromedp.SetValue(`#new-job input[name=name]`, "Security daily", chromedp.ByQuery),
				chromedp.SetValue(`#new-job select[name=kind]`, "security_check", chromedp.ByQuery),
				chromedp.Evaluate(`document.querySelector('#new-job select[name=kind]').dispatchEvent(new Event('change',{bubbles:true}))`, nil),
				chromedp.SetValue(`#new-job input[name=cron]`, "0 5 * * *", chromedp.ByQuery),
				chromedp.Click(`#new-job button[type=submit]`, chromedp.ByQuery),
				chromedp.WaitVisible(`#flash .banner-ok`, chromedp.ByQuery),
				chromedp.Poll(`location.pathname==='/ui/jobs' && document.body.textContent.includes('Security daily') && document.body.textContent.includes('Job scheduled.')`, nil),
			); err != nil {
				t.Fatal(err)
			}
		})
	}
}
