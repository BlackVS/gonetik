//go:build browser

package webui

import (
	"context"
	"fmt"
	"github.com/chromedp/chromedp"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestBrowserChannelTransition(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			h, st, _, _ := channelTransitionUI(t)
			srv := httptest.NewServer(h)
			defer srv.Close()
			alloc, stop := chromedp.NewExecAllocator(context.Background(), append(chromedp.DefaultExecAllocatorOptions[:], chromedp.NoSandbox, chromedp.WindowSize(int(width), 950))...)
			defer stop()
			ctx, cancel := chromedp.NewContext(alloc)
			defer cancel()
			ctx, timeout := context.WithTimeout(ctx, 45*time.Second)
			defer timeout()
			if err := chromedp.Run(ctx, chromedp.EmulateViewport(width, 950), chromedp.Navigate(srv.URL+"/ui/devices/1?tab=update"), chromedp.WaitVisible(`#tab-upd details summary`, chromedp.ByQuery), chromedp.Click(`#tab-upd details summary`, chromedp.ByQuery), chromedp.SetValue(`select[name="channel"]`, "long-term", chromedp.ByQuery), chromedp.Click(`form[action$="/channel-transition"] button`, chromedp.ByQuery), chromedp.WaitVisible(`dialog[open]`, chromedp.ByQuery), chromedp.Poll(`document.querySelector('dialog[open]').textContent.includes('DOWNGRADE') && document.querySelector('dialog[open]').textContent.includes('7.25.2 (stable)') && document.querySelector('dialog[open]').textContent.includes('7.24.7 (long-term)') && document.documentElement.scrollWidth<=innerWidth`, nil)); err != nil {
				t.Fatal(err)
			}
			if dir := os.Getenv("GONETIK_SCREENSHOT_DIR"); dir != "" {
				var b []byte
				if err := chromedp.Run(ctx, chromedp.FullScreenshot(&b, 90)); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("channel-confirm-%d.png", width)), b, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := chromedp.Run(ctx, chromedp.Click(`dialog[open] button[type="button"]`, chromedp.ByQuery), chromedp.Poll(`!document.querySelector('dialog[open]')`, nil)); err != nil {
				t.Fatal(err)
			}
			camps, err := st.ListCampaigns(context.Background())
			if err != nil || len(camps) != 0 {
				t.Fatal("cancel created a campaign", err)
			}
			if err := chromedp.Run(ctx, chromedp.Click(`form[action$="/channel-transition"] button`, chromedp.ByQuery), chromedp.WaitVisible(`dialog[open]`, chromedp.ByQuery), chromedp.Click(`dialog[open] button[type="submit"]`, chromedp.ByQuery), chromedp.WaitVisible(`#campaign-devices`, chromedp.ByQuery), chromedp.Poll(`document.querySelector('h1').textContent.includes('Channel transition')`, nil)); err != nil {
				t.Fatal(err)
			}
			camps, err = st.ListCampaigns(context.Background())
			if err != nil || len(camps) != 1 || camps[0].TargetVersion != "7.24.7" {
				t.Fatalf("confirmed campaign: %+v %v", camps, err)
			}
		})
	}
}
