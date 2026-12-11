//go:build browser

package webui

import (
	"context"
	"fmt"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/chromedp/chromedp"
)

func TestBrowserCoverageLargeFleetLayout(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			ctx, _ := browserOpen(t, width, 844, "/ui/", func(st *sqlite.Store) {
				for i := 0; i < 100; i++ {
					if _, err := st.CreateDevice(context.Background(), domain.Device{Name: fmt.Sprintf("router-%03d", i), Address: "192.0.2.1"}); err != nil {
						t.Fatal(err)
					}
				}
			})
			var ok bool
			if err := chromedp.Run(ctx, chromedp.Evaluate(`(()=>{
const region=document.querySelector('.coverage-scroll');
const button=document.querySelector('[aria-label="Refresh backup coverage"]');
const filter=document.querySelector('.coverage-filter');
const input=filter.querySelector('input[name="q"]');
const controls=[input, filter.querySelector('button'), filter.querySelector('a')];
const boxes=controls.map(el=>el.getBoundingClientRect());
return region.querySelectorAll('[data-coverage-device]').length===25 &&
!filter.querySelector('label') && input.getAttribute('aria-label')==='Find routers' &&
boxes.every(box=>Math.abs(box.height-boxes[0].height)<1) &&
(innerWidth<900 || boxes.every(box=>Math.abs(box.top-boxes[0].top)<1)) &&
region.scrollHeight>region.clientHeight && region.clientHeight<=innerHeight*0.6+1 &&
getComputedStyle(region.querySelector('th')).position==='sticky' &&
button.getBoundingClientRect().top>=region.getBoundingClientRect().bottom &&
button.textContent==='Refresh' && document.documentElement.scrollWidth<=innerWidth;
})()`, &ok)); err != nil {
				t.Fatal(err)
			}
			if !ok {
				t.Fatal("coverage must keep aligned search controls, a sticky header and Refresh below without overflow")
			}
			if err := chromedp.Run(ctx,
				chromedp.Click(`[data-coverage-device="1"] summary`, chromedp.ByQuery),
				chromedp.Click(`[aria-label="Refresh backup coverage"]`, chromedp.ByQuery),
				chromedp.Poll(`document.querySelector('[data-coverage-details="1"]').open && !document.querySelector('.htmx-request')`, nil),
				chromedp.Click(`#backup-coverage a[href*="page=2"]`, chromedp.ByQuery),
				chromedp.WaitVisible(`[data-coverage-device="26"]`, chromedp.ByQuery),
				chromedp.Click(`[aria-label="Refresh backup coverage"]`, chromedp.ByQuery),
				chromedp.Poll(`document.querySelectorAll('[data-coverage-device]').length===25 && document.querySelector('[data-coverage-device="26"]') && !document.querySelector('[data-coverage-device="1"]')`, nil)); err != nil {
				t.Fatal(err)
			}
		})
	}
}
