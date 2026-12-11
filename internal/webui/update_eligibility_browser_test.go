//go:build browser

package webui

import (
	"context"
	"fmt"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/chromedp/chromedp"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestBrowserUpdateEligibility(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			h, s := userUI(t, time.Now())
			ctx := context.Background()
			id, err := s.CreateDevice(ctx, domain.Device{Name: "Upgrade test router", Address: "127.0.0.1"})
			if err != nil {
				t.Fatal(err)
			}
			if err = s.RecordDeviceUpdateCheck(ctx, id, "7.24.2", "7.25.2", "stable", "", "", true); err != nil {
				t.Fatal(err)
			}
			srv := httptest.NewServer(h)
			defer srv.Close()
			alloc, cancel := chromedp.NewExecAllocator(ctx, append(chromedp.DefaultExecAllocatorOptions[:], chromedp.NoSandbox)...)
			defer cancel()
			ctx, cancel = chromedp.NewContext(alloc)
			defer cancel()
			ctx, cancel = context.WithTimeout(ctx, 45*time.Second)
			defer cancel()
			tile := `a.tile[href="/ui/devices?filter=updates"]`
			link := fmt.Sprintf(`a[href="/ui/devices/%d?tab=update"]`, id)
			if err = chromedp.Run(ctx, chromedp.EmulateViewport(width, 900), chromedp.Navigate(srv.URL+"/ui/"),
				chromedp.Poll(`document.querySelector('`+tile+` .tile-n')?.textContent==='1'`, nil),
				chromedp.Click(tile, chromedp.ByQuery), chromedp.WaitVisible(link, chromedp.ByQuery),
				chromedp.Poll(`document.querySelectorAll('#devices-table tbody tr[data-href]').length===1`, nil)); err != nil {
				t.Fatal(err)
			}

			if dir := os.Getenv("GONETIK_UPDATE_SCREENSHOTS"); dir != "" {
				var png []byte
				if err = chromedp.Run(ctx, chromedp.FullScreenshot(&png, 90)); err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(filepath.Join(dir, fmt.Sprintf("updates-%d.png", width)), png, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err = s.UpdateDeviceFacts(ctx, id, domain.Device{OSVersion: "7.25.2"}); err != nil {
				t.Fatal(err)
			}
			if err = chromedp.Run(ctx, chromedp.Navigate(srv.URL+"/ui/"),
				chromedp.Poll(`document.querySelector('`+tile+` .tile-n')?.textContent==='0'`, nil),
				chromedp.Click(tile, chromedp.ByQuery), chromedp.WaitVisible(`#devices-table`, chromedp.ByQuery),
				chromedp.Poll(`document.querySelectorAll('#devices-table tbody tr[data-href]').length===0`, nil),
				chromedp.Navigate(srv.URL+"/ui/devices"), chromedp.WaitVisible(`#devices-table`, chromedp.ByQuery),
				chromedp.Poll(`!document.querySelector('`+link+`') && document.documentElement.scrollWidth<=innerWidth`, nil)); err != nil {
				t.Fatal(err)
			}
		})
	}
}
