//go:build browser

package webui

import (
	"context"
	"fmt"
	"testing"

	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/chromedp/chromedp"
)

func TestBrowserDeviceGroups(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			var a, b int64
			ctx, base := browserOpen(t, width, 1000, "/ui/devices", func(st *sqlite.Store) {
				var err error
				a, err = st.CreateGroup(context.Background(), "Home routers", false)
				if err != nil {
					t.Fatal(err)
				}
				b, err = st.CreateGroup(context.Background(), "Lab routers", false)
				if err != nil {
					t.Fatal(err)
				}
			})
			if err := chromedp.Run(ctx,
				chromedp.Click(`[data-open-dialog="add-device"]`, chromedp.ByQuery),
				chromedp.SendKeys(`#add-device [name=name]`, "new-router", chromedp.ByQuery),
				chromedp.SendKeys(`#add-device [name=address]`, "192.0.2.1", chromedp.ByQuery),
				chromedp.SendKeys(`#add-device [name=username]`, "backup", chromedp.ByQuery),
				chromedp.Click(`#add-device [name=generate_key]`, chromedp.ByQuery),
				chromedp.Click(fmt.Sprintf(`#add-device [name=groups][value="%d"]`, a), chromedp.ByQuery),
				chromedp.Click(fmt.Sprintf(`#add-device [name=groups][value="%d"]`, b), chromedp.ByQuery),
			); err != nil {
				t.Fatal(err)
			}
			if _, err := chromedp.RunResponse(ctx, chromedp.Click(`#add-device button[type=submit]`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			var path string
			if err := chromedp.Run(ctx, chromedp.Evaluate(`location.pathname`, &path)); err != nil {
				t.Fatal(err)
			}
			if path != "/ui/devices/1/setup" {
				t.Fatalf("setup redirect: %s", path)
			}
			if err := chromedp.Run(ctx, chromedp.Navigate(base+"/ui/devices/1"), chromedp.WaitVisible(`#device-groups`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			check := func(want int) {
				t.Helper()
				var got int
				if err := chromedp.Run(ctx, chromedp.Evaluate(`document.querySelectorAll('#device-groups .tag').length`, &got)); err != nil {
					t.Fatal(err)
				}
				if got != want {
					t.Fatalf("group count %d, want %d", got, want)
				}
			}
			check(2)
			if err := chromedp.Run(ctx, chromedp.Click(`#edit-device-groups summary`, chromedp.ByQuery), chromedp.Click(fmt.Sprintf(`#edit-device-groups [value="%d"][name=groups]`, a), chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			var fits bool
			if err := chromedp.Run(ctx, chromedp.Evaluate(`(()=>{const r=document.querySelector('.device-group-form').getBoundingClientRect();return r.left>=0&&r.right<=innerWidth})()`, &fits)); err != nil {
				t.Fatal(err)
			}
			if !fits {
				t.Fatal("group editor overflows viewport")
			}
			if _, err := chromedp.RunResponse(ctx, chromedp.Click(`#edit-device-groups button`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			if err := chromedp.Run(ctx, chromedp.Reload(), chromedp.WaitVisible(`#device-groups`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			check(1)
			if err := chromedp.Run(ctx, chromedp.Click(`#edit-device-groups summary`, chromedp.ByQuery), chromedp.Click(fmt.Sprintf(`#edit-device-groups [value="%d"][name=groups]`, b), chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			if _, err := chromedp.RunResponse(ctx, chromedp.Click(`#edit-device-groups button`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			check(1)
			var automatic bool
			if err := chromedp.Run(ctx, chromedp.Evaluate(`document.querySelector('#device-groups').textContent.includes('Default (automatic)')`, &automatic)); err != nil || !automatic {
				t.Fatalf("automatic membership missing: %v", err)
			}
		})
	}
}
