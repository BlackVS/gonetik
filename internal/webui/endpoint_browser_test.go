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

func TestBrowserEndpointEdit(t *testing.T) {
	for _, width := range []int64{390, 1280} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			var st *sqlite.Store
			ctx, _ := browserOpen(t, width, 844, "/ui/devices/1", func(s *sqlite.Store) {
				st = s
				if width == 390 {
					seedSSHIdentity(t, s)
					return
				}
				if _, err := s.CreateDevice(context.Background(), domain.Device{Name: "typo", Address: "192.0.2.9"}); err != nil {
					t.Fatal(err)
				}
			})
			var fits bool
			if err := chromedp.Run(ctx,
				chromedp.Poll(`document.querySelector('#edit-endpoint summary[aria-label^="Edit address"] svg').getBoundingClientRect().left >= document.querySelector('#device-endpoint').getBoundingClientRect().right`, nil),
				chromedp.Click("#edit-endpoint svg", chromedp.ByQuery),
				chromedp.WaitVisible("#edit-endpoint button", chromedp.ByQuery),
				chromedp.Evaluate(`document.documentElement.scrollWidth <= innerWidth && document.querySelector('#edit-endpoint button').getBoundingClientRect().right <= innerWidth`, &fits),
				chromedp.SetValue("#edit-endpoint input[name=address]", "192.0.2.25", chromedp.ByQuery),
				chromedp.SetValue("#edit-endpoint input[name=port]", "2222", chromedp.ByQuery),
				chromedp.Click("#edit-endpoint button", chromedp.ByQuery),
				chromedp.WaitVisible("#flash .banner", chromedp.ByQuery),
				chromedp.WaitReady("#device-endpoint", chromedp.ByQuery),
			); err != nil {
				t.Fatal(err)
			}
			dev, err := st.GetDevice(context.Background(), 1)
			if !fits || err != nil || dev.Port != 2222 || dev.Address != "192.0.2.25" {
				t.Fatalf("fits=%v address=%s port=%d err=%v", fits, dev.Address, dev.Port, err)
			}
		})
	}
}
