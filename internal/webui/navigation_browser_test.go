//go:build browser

package webui

import (
	"fmt"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
	"testing"
)

func TestBrowserGroupedNavigation(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			ctx, _ := browserOpen(t, width, 600, "/ui/devices", nil)
			var ok bool
			check := func(script string) {
				t.Helper()
				if err := chromedp.Run(ctx, chromedp.Evaluate(script, &ok)); err != nil {
					t.Fatal(err)
				}
				if !ok {
					var geometry string
					_ = chromedp.Run(ctx, chromedp.Evaluate(`JSON.stringify({active:document.activeElement.outerHTML,rect:document.activeElement.getBoundingClientRect(),height:innerHeight,sidebar:document.querySelector('#sidebar').getBoundingClientRect(),scroll:document.querySelector('#sidebar').scrollTop})`, &geometry))
					t.Log(geometry)
					t.Fatalf("navigation assertion failed: %s", script)
				}
			}
			check(`Array.from(document.querySelectorAll('#site-nav .nav-heading')).map(e=>e.textContent).join('|')==='General|Configuration|Security|Tasks|Audit & logs|Settings'`)
			check(`(()=>{const h=getComputedStyle(document.querySelector('.nav-heading'));const a=getComputedStyle(document.querySelector('#site-nav a'));return h.backgroundColor!==a.backgroundColor && Number(h.fontWeight)>Number(a.fontWeight) && parseFloat(getComputedStyle(document.querySelectorAll('.nav-group')[1]).marginTop)>=24})()`)
			check(`document.querySelector('#site-nav a.active').getAttribute('href')==='/ui/devices' && document.querySelectorAll('#site-nav [aria-current="page"]').length===1`)
			if width < 900 {
				check(`getComputedStyle(document.querySelector('#site-nav')).display==='none'`)
				if err := chromedp.Run(ctx, chromedp.Focus(`#nav-toggle`, chromedp.ByQuery), chromedp.KeyEvent(kb.Enter), chromedp.WaitVisible(`#site-nav`, chromedp.ByQuery)); err != nil {
					t.Fatal(err)
				}
				check(`document.querySelector('#nav-toggle').getAttribute('aria-expanded')==='true' && document.querySelector('#sidebar').getBoundingClientRect().height<=innerHeight`)
			} else {
				check(`getComputedStyle(document.querySelector('#nav-toggle')).display==='none'`)
			}
			if err := chromedp.Run(ctx, chromedp.Focus(`#site-nav a`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			for _, path := range []string{"/ui/", "/ui/devices", "/ui/admin?tab=groups", "/ui/recovery", "/ui/diff", "/ui/changes", "/ui/security", "/ui/security/config-checks", "/ui/campaigns", "/ui/jobs", "/ui/external-copies", "/ui/audit", "/ui/admin?tab=instance", "/ui/admin?tab=certificates", "/ui/admin?tab=access", "/ui/admin?tab=backups", "/ui/admin?tab=notifications", "/ui/account"} {
				if (path == "/ui/changes" && !hasCapability("configuration.changes")) || (path == "/ui/external-copies" && !hasCapability("storage.s3")) {
					continue
				}
				check(fmt.Sprintf(`document.activeElement.getAttribute('href')===%q && (()=>{const r=document.activeElement.getBoundingClientRect();return r.top>=0 && r.bottom<=innerHeight})()`, path))
				if err := chromedp.Run(ctx, chromedp.KeyEvent(kb.Tab)); err != nil {
					t.Fatal(err)
				}
			}
			if err := chromedp.Run(ctx, chromedp.KeyEvent(kb.Tab)); err != nil {
				t.Fatal(err)
			}
			// Chromium scrolls in whole pixels, but Linux font metrics put the
			// button edge at a fractional pixel (observed bottom: 600.375 at 600px).
			// Allow only that rounding difference, not an off-screen control.
			check(`document.activeElement.id==='logout' && document.activeElement.getBoundingClientRect().bottom<=innerHeight+1`)
			check(`document.documentElement.scrollWidth<=innerWidth`)
			if width < 900 {
				if err := chromedp.Run(ctx, chromedp.Focus(`#nav-toggle`, chromedp.ByQuery), chromedp.KeyEvent(kb.Enter)); err != nil {
					t.Fatal(err)
				}
				check(`getComputedStyle(document.querySelector('#site-nav')).display==='none' && document.querySelector('#nav-toggle').getAttribute('aria-expanded')==='false'`)
				if err := chromedp.Run(ctx, chromedp.KeyEvent(kb.Enter), chromedp.Focus(`#site-nav a[href="/ui/jobs"]`, chromedp.ByQuery)); err != nil {
					t.Fatal(err)
				}
				if _, err := chromedp.RunResponse(ctx, chromedp.KeyEvent(kb.Enter)); err != nil {
					t.Fatal(err)
				}
				check(`location.pathname==='/ui/jobs' && getComputedStyle(document.querySelector('#site-nav')).display==='none'`)
			}
		})
	}
}
