//go:build browser

package webui

import (
	"context"
	"fmt"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/chromedp/chromedp"
	"testing"
)

func TestBrowserAutomaticGroup(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			var auto, explicit int64
			ctx, base := browserOpen(t, width, 1000, "/ui/admin", func(st *sqlite.Store) {
				var err error
				auto, err = st.GroupByName(context.Background(), "Default (automatic)")
				if err != nil {
					t.Fatal(err)
				}
				explicit, err = st.CreateGroup(context.Background(), "Default", false)
				if err != nil {
					t.Fatal(err)
				}
				_, err = st.CreateDevice(context.Background(), domain.Device{Name: "ungrouped-router", Address: "192.0.2.1"})
				if err != nil {
					t.Fatal(err)
				}
			})
			assert := func(js string) {
				t.Helper()
				var ok bool
				if err := chromedp.Run(ctx, chromedp.Evaluate(js, &ok)); err != nil || !ok {
					t.Fatalf("browser assertion: %s (%v)", js, err)
				}
			}
			card := fmt.Sprintf("#group-%d", auto)
			assert(fmt.Sprintf(`(()=>{const c=document.querySelector(%q);return c.textContent.includes('1 member')&&c.textContent.includes('ungrouped-router')&&!c.querySelector('form')&&!document.querySelector('#delete-group option[value="%d"]')&&c.getBoundingClientRect().right<=innerWidth})()`, card, auto))
			if err := chromedp.Run(ctx, chromedp.Navigate(base+"/ui/devices/1"), chromedp.WaitVisible("#device-groups"), chromedp.Click("#edit-device-groups summary"), chromedp.Focus(fmt.Sprintf(`#edit-device-groups input[value="%d"]`, explicit)), chromedp.KeyEvent(" ")); err != nil {
				t.Fatal(err)
			}
			assert(fmt.Sprintf(`!document.querySelector('#edit-device-groups input[value="%d"]')`, auto))
			if _, err := chromedp.RunResponse(ctx, chromedp.Click("#edit-device-groups button")); err != nil {
				t.Fatal(err)
			}
			assert(`document.querySelector('#device-groups').textContent.trim()==='Default'`)
			if err := chromedp.Run(ctx, chromedp.Navigate(base+"/ui/admin"), chromedp.WaitVisible(card)); err != nil {
				t.Fatal(err)
			}
			assert(fmt.Sprintf(`document.querySelector(%q).textContent.includes('0 members')`, card))
			if err := chromedp.Run(ctx, chromedp.Navigate(base+"/ui/jobs"), chromedp.Click(`[data-open-dialog="new-job"]`), chromedp.SendKeys(`#new-job [name=name]`, "Default backup"), chromedp.SendKeys(`#new-job [name=cron]`, "0 0 * * *"), chromedp.Focus(`#new-job [name=target_groups][value="Default (automatic)"]`), chromedp.KeyEvent(" ")); err != nil {
				t.Fatal(err)
			}
			assert(`(()=>{const p=document.querySelector('#new-job .device-group-picker').getBoundingClientRect();return p.left>=0&&p.right<=innerWidth&&document.querySelector('#new-job [value="Default (automatic)"]').checked})()`)
			if _, err := chromedp.RunResponse(ctx, chromedp.Click(`#new-job button[type=submit]`)); err != nil {
				t.Fatal(err)
			}
			assert(`document.querySelector('#job-1').textContent.includes('Default backup')`)
		})
	}
}
