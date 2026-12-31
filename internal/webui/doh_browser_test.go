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
				chromedp.Click("#tabbtn-dns", chromedp.ByQuery), chromedp.WaitVisible("#check-doh", chromedp.ByQuery), chromedp.Click("#check-doh", chromedp.ByQuery), chromedp.WaitVisible("#doh-result h3", chromedp.ByQuery),
				chromedp.Poll(`document.querySelector('#doh-result h3 .pill-busy')?.textContent==='Warning' && document.querySelector('#doh-result .kv .pill-ok')?.textContent==='Passed' && document.querySelector('#doh-result .kv .pill-idle')?.textContent==='Info'`, nil),
				chromedp.Evaluate(`document.querySelector('#doh-result .kv tbody').insertRow().insertCell().textContent='';document.querySelector('#doh-result .kv tbody tr:last-child').insertCell().textContent='a'.repeat(64);true`, nil),
				chromedp.Poll(`document.querySelector('#doh-result .kv').getBoundingClientRect().right<=innerWidth+1`, nil),
				chromedp.Click("#doh-result summary", chromedp.ByQuery),
				chromedp.Text("#doh-result", &text, chromedp.ByQuery),
				chromedp.ActionFunc(func(ctx context.Context) error {
					dir := os.Getenv("GONETIK_DNS_SCREENSHOTS")
					if dir == "" {
						return nil
					}
					var buf []byte
					if err := chromedp.FullScreenshot(&buf, 100).Do(ctx); err != nil {
						return err
					}
					return os.WriteFile(filepath.Join(dir, fmt.Sprintf("dns-%d.png", width)), buf, 0600)
				}),
				chromedp.Poll(`document.querySelector('#doh-result').getBoundingClientRect().right<=innerWidth+1 && !document.querySelector('#check-doh').disabled`, nil),
				chromedp.Click("#check-doh", chromedp.ByQuery), chromedp.WaitVisible("#doh-result [role=alert]", chromedp.ByQuery),
				chromedp.Poll(`!document.querySelector('#doh-result h3') && !document.querySelector('#doh-result').textContent.includes('private')`, nil)); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(text, "Router DNS") || !strings.Contains(text, "Router Fetch") || !strings.Contains(text, "Cloudflare") || !strings.Contains(text, "Disabled") || !strings.Contains(text, "Missing trusted CA") {
				t.Fatal("missing DoH details")
			}
			var repair, provider bool
			if err := chromedp.Run(ctx,
				chromedp.Evaluate(`!!document.querySelector('#doh-provider')`, &provider),
				chromedp.Evaluate(`!!document.querySelector('#doh-repair')`, &repair),
				chromedp.Poll(`!document.querySelector('#doh-chain') && location.search.includes('tab=dns')`, nil)); err != nil {
				t.Fatal(err)
			}
			var flush bool
			if err := chromedp.Run(ctx, chromedp.Evaluate("!!document.querySelector('input[name=flush]')", &flush)); err != nil || flush != repair {
				t.Fatal("incorrect cache control", err)
			}
			if provider != repair || repair != hasCapability("configuration.changes") {
				t.Fatal("wrong DoH edition controls")
			}
			if provider {
				if err := chromedp.Run(ctx,
					chromedp.Click("#doh-provider summary", chromedp.ByQuery),
					chromedp.Evaluate(`(() => {
    let form = document.querySelector('#doh-provider form');
    form.elements.provider.value = 'nextdns';
    window.dispatchEvent(new Event('pageshow'));
    if (form.elements.profile.disabled || !form.elements.endpoint.disabled) throw new Error('restored profile');
    const replacement = form.cloneNode(true);
    replacement.elements.provider.value = 'custom';
    form.replaceWith(replacement);
    form = replacement;
    htmx.process(form);
    form.dispatchEvent(new Event('htmx:afterSwap', {bubbles:true}));
    if (form.elements.endpoint.disabled || !form.elements.profile.disabled) throw new Error('swapped endpoint');
    const select = form.elements.provider;
    for (const value of ['', 'nextdns', 'custom', 'cloudflare', 'google', 'quad9', 'adguard', 'controld', 'nextdns', '', 'custom']) {
        if (value || select.value) {
            select.value = value;
            select.dispatchEvent(new Event('change', {bubbles:true}));
        }
        for (const [name, option] of [['profile','nextdns'], ['endpoint','custom']]) {
            const input = form.elements[name], active = option === value;
            if (input.disabled === active || input.required !== active ||
                Boolean(input.getClientRects().length) !== active || new FormData(form).has(name) !== active)
                throw new Error('Wrong provider field state for ' + value + ' / ' + name);
        }
    }
})()`, nil),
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
