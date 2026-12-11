//go:build browser

package webui

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/chromedp/chromedp"
	"golang.org/x/crypto/ssh"
)

func TestBrowserSSHIdentityRecovery(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			var st *sqlite.Store
			var key ssh.PublicKey
			ctx, base := browserOpen(t, width, 844, "/ui/devices/1?tab=update", func(s *sqlite.Store) { st = s; _, key = seedSSHIdentity(t, s) })
			var shot []byte
			if err := chromedp.Run(ctx,
				chromedp.WaitVisible(`#ssh-identity-warning`, chromedp.ByQuery),
				chromedp.ActionFunc(func(ctx context.Context) error {
					var dims []int
					if err := chromedp.Evaluate(`[document.documentElement.scrollWidth,innerWidth]`, &dims).Do(ctx); err != nil {
						return err
					}
					if dims[0] > dims[1] {
						return fmt.Errorf("page overflows: %v", dims)
					}
					return nil
				}),
				chromedp.CaptureScreenshot(&shot),
				chromedp.Click(`#ssh-identity-warning button`, chromedp.ByQuery),
				chromedp.WaitVisible(`dialog[open]`, chromedp.ByQuery),
			); err != nil {
				t.Fatal(err)
			}
			if dir := os.Getenv("GONETIK_VISUAL_DIR"); dir != "" {
				if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("ssh-identity-%d.png", width)), shot, 0600); err != nil {
					t.Fatal(err)
				}
			}
			// An endpoint change between confirmation and submission must fail visibly.
			if err := st.SetDeviceAddress(context.Background(), 1, "192.0.2.2", 22); err != nil {
				t.Fatal(err)
			}
			if err := chromedp.Run(ctx,
				chromedp.Click(`dialog[open] button[type="submit"]`, chromedp.ByQuery),
				chromedp.WaitVisible(`#flash .banner-error`, chromedp.ByQuery),
			); err != nil {
				t.Fatal(err)
			}
			dev, _ := st.GetDevice(context.Background(), 1)
			// Re-observe the replacement key at the new endpoint.
			if _, err := st.ObserveHostKey(context.Background(), dev, key); err != nil {
				t.Fatal(err)
			}
			if err := chromedp.Run(ctx,
				chromedp.Navigate(base+"/ui/devices/1?tab=update"),
				chromedp.WaitVisible(`#ssh-identity-warning button`, chromedp.ByQuery),
				chromedp.Click(`#tabbtn-bin`, chromedp.ByQuery),
				chromedp.Click(`#ssh-identity-warning button`, chromedp.ByQuery),
				chromedp.WaitVisible(`dialog[open]`, chromedp.ByQuery),
				chromedp.Click(`dialog[open] button[type="submit"]`, chromedp.ByQuery),
				chromedp.WaitVisible(`#flash .banner-ok`, chromedp.ByQuery),
				chromedp.Poll(`!document.querySelector('#ssh-identity-warning') && location.search.includes('tab=binary') && document.querySelector('#flash').textContent.includes('Replacement SSH key trusted')`, nil),
			); err != nil {
				t.Fatal(err)
			}
		})
	}
}
