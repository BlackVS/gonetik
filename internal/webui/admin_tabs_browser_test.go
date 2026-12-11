//go:build browser

package webui

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
)

func TestBrowserAdminSections(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			ctx, base := browserOpen(t, width, 1000, "/ui/admin", nil)
			check := func(js string) {
				t.Helper()
				var ok bool
				if err := chromedp.Run(ctx, chromedp.Evaluate(js, &ok)); err != nil {
					t.Fatal(err)
				}
				if !ok {
					t.Fatalf("section check failed: %s", js)
				}
			}
			openMenu := func() {
				t.Helper()
				if width < 900 {
					if err := chromedp.Run(ctx, chromedp.Click(`#nav-toggle`, chromedp.ByQuery), chromedp.WaitVisible(`#site-nav`, chromedp.ByQuery)); err != nil {
						t.Fatal(err)
					}
				}
			}

			check(`document.querySelector('.admin-groups')!==null && document.querySelector('h1').textContent==='Device groups' && !document.querySelector('.admin-tabs')`)
			if _, err := chromedp.RunResponse(ctx, chromedp.SendKeys(`.group-create [name=name]`, "Tab test", chromedp.ByQuery), chromedp.Click(`.group-create button`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			check(`location.search==='?tab=groups' && [...document.querySelectorAll('.group-card h3')].some(h=>h.textContent==='Tab test')`)
			openMenu()
			if _, err := chromedp.RunResponse(ctx, chromedp.Focus(`#site-nav a[href$="access"]`, chromedp.ByQuery), chromedp.KeyEvent(kb.Enter)); err != nil {
				t.Fatal(err)
			}
			check(`location.search==='?tab=access' && document.querySelector('#site-nav [aria-current=page]').textContent==='Access & security' && !document.querySelector('.admin-groups')`)
			if _, err := chromedp.RunResponse(ctx, chromedp.SendKeys(`form[action="/ui/admin/tokens"] [name=name]`, "browser-token", chromedp.ByQuery), chromedp.Click(`form[action="/ui/admin/tokens"] button`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			check(`document.querySelector('.banner-ok')!==null && document.querySelector('#site-nav [aria-current=page]').getAttribute('href')==='/ui/admin?tab=access'`)
			confirmBrowserAction(t, ctx, chromedp.Click(`form[action="/ui/admin/tokens/browser-token/revoke"] button`, chromedp.ByQuery))
			check(`location.search==='?tab=access' && !document.querySelector('form[action="/ui/admin/tokens/browser-token/revoke"]')`)
			openMenu()
			if _, err := chromedp.RunResponse(ctx, chromedp.Click(`#site-nav a[href$="backups"]`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			if err := chromedp.Run(ctx, chromedp.Reload(), chromedp.WaitVisible(`#retention-heading`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			check(`location.search==='?tab=backups' && document.querySelector('#site-nav [aria-current=page]').textContent==='Backup storage & retention'`)
			if _, err := chromedp.RunResponse(ctx, chromedp.Click(`a[href="/ui/admin/retention"]`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			if _, err := chromedp.RunResponse(ctx, chromedp.Click(`#page a[href="/ui/admin?tab=backups"]`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			check(`location.search==='?tab=backups' && document.querySelector('#retention-heading')!==null`)
			for _, entry := range []struct{ tab, title string }{{"instance", "Instance"}, {"notifications", "Notifications"}, {"access", "Access & security"}, {"backups", "Backup storage & retention"}} {
				openMenu()
				if _, err := chromedp.RunResponse(ctx, chromedp.Focus(`#site-nav a[href="/ui/admin?tab=`+entry.tab+`"]`, chromedp.ByQuery), chromedp.KeyEvent(kb.Enter)); err != nil {
					t.Fatal(err)
				}
				check(fmt.Sprintf(`document.querySelector('h1').textContent===%q && document.querySelectorAll('#site-nav [aria-current=page]').length===1 && document.querySelector('#site-nav [aria-current=page]').textContent===%q && document.documentElement.scrollWidth<=innerWidth`, entry.title, entry.title))
			}
			if hasCapability("storage.s3") {
				if _, err := chromedp.RunResponse(ctx, chromedp.Click(`#page a[href="/ui/admin/s3"]`, chromedp.ByQuery)); err != nil {
					t.Fatal(err)
				}
				check(`document.querySelector('#site-nav [aria-current=page]').textContent==='Backup storage & retention'`)
			}
			openMenu()
			if dir := os.Getenv("GONETIK_SCREENSHOT_DIR"); dir != "" {
				var png []byte
				if err := chromedp.Run(ctx, chromedp.FullScreenshot(&png, 90)); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("settings-%d.png", width)), png, 0600); err != nil {
					t.Fatal(err)
				}
			}

			if err := chromedp.Run(ctx, chromedp.Navigate(base+"/ui/admin?tab=unknown"), chromedp.WaitVisible(`.admin-groups`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
		})
	}
}
