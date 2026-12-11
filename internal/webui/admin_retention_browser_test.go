//go:build browser

package webui

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/BlackVS/gonetik/internal/retention"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/chromedp/chromedp"
)

func TestBrowserAdminRetentionSummary(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			var store *sqlite.Store
			ctx, _ := browserOpen(t, width, 1000, "/ui/admin?tab=backups", func(s *sqlite.Store) { store = s })
			for _, mode := range []string{"legacy configuration", "calendar"} {
				if mode == "calendar" {
					p := retention.Policy{KeepLast: 4, Weekly: 3, Monthly: 2, Yearly: 1, Timezone: "UTC"}
					if _, err := store.SaveRetentionDraft(context.Background(), p, 0, "operator"); err != nil {
						t.Fatal(err)
					}
					if _, err := store.SelectRetentionDraft(context.Background(), 1, 0, "operator"); err != nil {
						t.Fatal(err)
					}
					if _, err := chromedp.RunResponse(ctx, chromedp.Reload()); err != nil {
						t.Fatal(err)
					}
				}
				var heading string
				var fits bool
				if err := chromedp.Run(ctx,
					chromedp.Text(`#retention-mode`, &heading, chromedp.ByQuery),
					chromedp.Evaluate(`document.documentElement.scrollWidth <= innerWidth`, &fits),
				); err != nil {
					t.Fatal(err)
				}
				if heading != "Active policy: "+mode || !fits {
					t.Fatalf("mode=%q, heading=%q, fits=%v", mode, heading, fits)
				}
				if dir := os.Getenv("GONETIK_SCREENSHOT_DIR"); dir != "" {
					var png []byte
					if err := chromedp.Run(ctx, chromedp.FullScreenshot(&png, 90)); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("admin-retention-%s-%d.png", mode, width)), png, 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			if _, err := chromedp.RunResponse(ctx, chromedp.Click(`a[href="/ui/admin/retention"]`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
			if err := chromedp.Run(ctx, chromedp.WaitVisible(`#active-retention`, chromedp.ByQuery)); err != nil {
				t.Fatal(err)
			}
		})
	}
}
