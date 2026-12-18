//go:build browser

package webui

import (
	"context"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
)

func TestBrowserDoH(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			h, _ := dohHandler(t, fakeSessions{})
			srv := httptest.NewServer(h)
			defer srv.Close()
			alloc, stop := chromedp.NewExecAllocator(context.Background(), append(chromedp.DefaultExecAllocatorOptions[:], chromedp.NoSandbox)...)
			defer stop()
			ctx, closeBrowser := chromedp.NewContext(alloc)
			defer closeBrowser()
			ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			var text string
			if err := chromedp.Run(ctx, chromedp.EmulateViewport(width, 900), chromedp.Navigate(srv.URL+"/ui/devices/1"),
				chromedp.Click("#check-doh", chromedp.ByQuery), chromedp.WaitVisible("#doh-result h3", chromedp.ByQuery),
				chromedp.Click("#doh-result summary", chromedp.ByQuery),
				chromedp.Text("#doh-result", &text, chromedp.ByQuery),
				chromedp.Poll(`document.querySelector('#doh-result').getBoundingClientRect().right<=innerWidth+1 && !document.querySelector('#check-doh').disabled`, nil),
				chromedp.Click("#check-doh", chromedp.ByQuery), chromedp.WaitVisible("#doh-result [role=alert]", chromedp.ByQuery),
				chromedp.Poll(`!document.querySelector('#doh-result h3') && !document.querySelector('#doh-result').textContent.includes('private')`, nil)); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(text, "Cloudflare") || !strings.Contains(text, "Disabled") || !strings.Contains(text, "Missing trusted CA") {
				t.Fatal("missing DoH details")
			}
			var repair, provider bool
			if err := chromedp.Run(ctx,
				chromedp.Evaluate(`!!document.querySelector('#doh-provider')`, &provider),
				chromedp.Evaluate(`!!document.querySelector('#doh-repair')`, &repair),
				chromedp.Click("#doh-chain", chromedp.ByQuery),
				chromedp.Poll(`document.querySelector('#doh-result').textContent.includes('SSH identity') && !document.querySelector('#doh-chain').disabled`, nil)); err != nil {
				t.Fatal(err)
			}
			if provider != repair || repair != hasCapability("configuration.changes") {
				t.Fatal("wrong DoH edition controls")
			}
			if provider {
				if err := chromedp.Run(ctx,
					chromedp.Click("#doh-provider summary", chromedp.ByQuery),
					chromedp.SetValue("#doh-provider select", "custom", chromedp.ByQuery),
					chromedp.SendKeys("#doh-provider input[name=endpoint]", "https://example.org/private-token", chromedp.ByQuery),
					chromedp.Poll(`document.querySelector('#doh-provider input[name=endpoint]').getBoundingClientRect().right<=innerWidth+1`, nil),
					chromedp.Click("#doh-provider button", chromedp.ByQuery),
					chromedp.WaitVisible("#flash .banner", chromedp.ByQuery),
					chromedp.Text("#flash", &text, chromedp.ByQuery)); err != nil {
					t.Fatal(err)
				}
				if strings.Contains(text, "private-token") || !strings.Contains(text, "SSH identity") {
					t.Fatal("wrong refusal")
				}
			}
		})
	}
}
