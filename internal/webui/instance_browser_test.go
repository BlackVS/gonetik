//go:build browser

package webui

import (
	"fmt"
	"github.com/chromedp/chromedp"
	"testing"
)

func TestBrowserInstanceURLPendingRestart(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			ctx, _ := browserOpen(t, width, 900, "/ui/admin?tab=instance", nil)
			var compact bool
			if err := chromedp.Run(ctx, chromedp.Evaluate(`(() => {
                const link = document.querySelector('#instance-upgrade-status a[href$="#gonetik-upgrade"]');
                return link && link.offsetWidth > 0 && link.offsetWidth < link.parentElement.clientWidth && link.getBoundingClientRect().right <= innerWidth;
            })()`, &compact)); err != nil || !compact {
				t.Fatalf("upgrade refresh link should fit its content and viewport: %v", err)
			}
			var active string
			if _, err := chromedp.RunResponse(ctx,
				chromedp.Text(`#instance-active-url`, &active, chromedp.ByQuery),
				chromedp.SendKeys(`[name=public_url]`, "https://new.example.com:9443", chromedp.ByQuery),
				chromedp.Click(`[name=acknowledge]`, chromedp.ByQuery),
				chromedp.Click(`form[action='/ui/admin/instance'] button`, chromedp.ByQuery),
			); err != nil {
				t.Fatal(err)
			}
			if err := chromedp.Run(ctx,
				chromedp.Poll(`document.getElementById('instance-next-url').textContent==='https://new.example.com:9443'`, nil),
				chromedp.Poll(`document.querySelector('.instance-settings [role=status]').textContent.includes('Restart required')`, nil),
			); err != nil {
				t.Fatal(err)
			}
			var after string
			var overflow bool
			if err := chromedp.Run(ctx, chromedp.Text(`#instance-active-url`, &after, chromedp.ByQuery), chromedp.Evaluate(`document.documentElement.scrollWidth>innerWidth`, &overflow)); err != nil {
				t.Fatal(err)
			}
			if after != active || overflow {
				t.Fatalf("active changed=%v overflow=%v", after != active, overflow)
			}
			if _, err := chromedp.RunResponse(ctx,
				chromedp.Evaluate(`document.querySelector('[name=public_url]').value=''; document.querySelector('[name=acknowledge]').checked=true; document.querySelector('form[action="/ui/admin/instance"]').requestSubmit()`, nil),
			); err != nil {
				t.Fatal(err)
			}
			if err := chromedp.Run(ctx,
				chromedp.Poll(`document.getElementById('instance-next-url').textContent.includes('Default localhost') && !document.querySelector('.instance-settings [role=status]')`, nil),
			); err != nil {
				t.Fatal(err)
			}
		})
	}
}
