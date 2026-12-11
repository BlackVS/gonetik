//go:build browser

package webui

import (
	"fmt"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
	"strings"
	"testing"
)

func TestBrowserRunDetails(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			var id int64
			message := "backup save: not enough permissions (9)\n<script>unsafe</script>\n" + strings.Repeat("long-error-token", 70)
			ctx, base := browserOpen(t, width, 900, "/ui/", func(st *sqlite.Store) { id = seedFailedRun(t, st, message) })
			link := fmt.Sprintf(`a[href="/ui/jobs/runs/%d"]`, id)
			for _, start := range []string{"/ui/", "/ui/jobs"} {
				var body string
				var overflow bool
				if err := chromedp.Run(ctx, chromedp.Navigate(base+start), chromedp.WaitVisible(link, chromedp.ByQuery), chromedp.Focus(link, chromedp.ByQuery), chromedp.KeyEvent(kb.Enter), chromedp.WaitVisible("#run-error", chromedp.ByQuery), chromedp.Text("#run-error", &body, chromedp.ByQuery), chromedp.Evaluate(`document.documentElement.scrollWidth>innerWidth`, &overflow)); err != nil {
					t.Fatal(err)
				}
				if body != message || overflow {
					t.Fatalf("body matches=%v overflow=%v", body == message, overflow)
				}
				back := fmt.Sprintf(`a[href="/ui/jobs?run=%d"]`, id)
				if err := chromedp.Run(ctx, chromedp.Focus(back, chromedp.ByQuery), chromedp.KeyEvent(kb.Enter), chromedp.WaitVisible(fmt.Sprintf("#run-%d", id), chromedp.ByQuery)); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
