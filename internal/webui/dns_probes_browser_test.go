//go:build browser

package webui

import (
	"context"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
)

func TestBrowserDNSProbes(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			h, _, _ := probeHandler(t, fakeSessions{})
			srv := httptest.NewServer(h)
			defer srv.Close()
			alloc, stop := chromedp.NewExecAllocator(context.Background(), append(chromedp.DefaultExecAllocatorOptions[:], chromedp.NoSandbox)...)
			defer stop()
			ctx, done := chromedp.NewContext(alloc)
			defer done()
			ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
			defer cancel()
			var buf []byte
			value := "intranet.test"
			wantSelectors := 0
			if binaryEdition() == "Pro" {
				value += "\nexternal.test"
				wantSelectors = 2
			}
			if err := chromedp.Run(ctx, chromedp.EmulateViewport(width, 900), chromedp.Navigate(srv.URL+"/ui/devices/1?tab=dns"),
				chromedp.Click("#dns-probes summary", chromedp.ByQuery),
				chromedp.SetValue("#dns-domains", value, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			if _, err := chromedp.RunResponse(ctx,
				chromedp.Click("#dns-probes button", chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			if err := chromedp.Run(ctx,
				chromedp.Poll(`document.querySelector('#dns-probes summary')?.textContent.includes('Custom')`, nil),
				chromedp.Poll(`document.querySelector('#dns-probes').open && !location.href.includes('intranet.test') && document.querySelector('#flash').textContent.includes('DNS test settings saved')`, nil),
				chromedp.Poll(fmt.Sprintf(`(() => {
					const lists = document.querySelectorAll('#dns-probes #forwarder-check select[name=name]');
					return lists.length === %d && Array.from(lists).every(s =>
						s.options.length === 2 && s.options[0].value === 'intranet.test' && s.options[1].value === 'external.test');
				})()`, wantSelectors), nil),
				chromedp.Click("#check-doh", chromedp.ByQuery),
				chromedp.Poll(`document.querySelector('#doh-result')?.textContent.includes('intranet.test')`, nil),
				chromedp.Poll(`document.querySelector('#dns-domains').value.startsWith('intranet.test') && document.querySelector('#tab-dns').scrollWidth<=document.querySelector('#tab-dns').clientWidth+1`, nil),
				chromedp.Screenshot("#tab-dns", &buf, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			if dir := os.Getenv("GONETIK_DNS_SCREENSHOTS"); dir != "" {
				if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("probes-%s-%d.png", binaryEdition(), width)), buf, 0600); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
