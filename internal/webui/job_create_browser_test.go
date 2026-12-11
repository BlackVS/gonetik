//go:build browser

package webui

import (
	"context"
	"fmt"
	"testing"

	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
)

func TestBrowserJobCreateExportMode(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			var st *sqlite.Store
			ctx, base := browserOpen(t, width, 900, "/ui/jobs", func(s *sqlite.Store) { st = s })
			for i, mode := range []string{"true", "false"} {
				if err := chromedp.Run(ctx,
					chromedp.Navigate(base+"/ui/jobs"),
					chromedp.Click(`[data-open-dialog="new-job"]`, chromedp.ByQuery),
					chromedp.SetValue(`#new-job input[name="name"]`, "weekly-"+mode, chromedp.ByQuery),
					chromedp.SetValue(`#new-job input[name="cron"]`, "0 2 * * 0", chromedp.ByQuery),
					chromedp.Evaluate(`(()=>{const s=document.querySelector('#new-job select[name="kind"]');s.value='binary_backup';s.dispatchEvent(new Event('change',{bubbles:true}));})()`, nil),
					chromedp.Poll(`document.getElementById('new-job-export-mode').hidden && document.querySelector('#new-job select[name="sensitive"]').disabled`, nil),
					chromedp.Evaluate(`(()=>{const s=document.querySelector('#new-job select[name="kind"]');s.value='config_backup';s.dispatchEvent(new Event('change',{bubbles:true}));})()`, nil),
					chromedp.WaitVisible(`#new-job select[name="sensitive"]`, chromedp.ByQuery),
					chromedp.SetValue(`#new-job select[name="sensitive"]`, mode, chromedp.ByQuery),
					chromedp.Poll(`document.getElementById('new-job').scrollWidth <= document.getElementById('new-job').clientWidth`, nil),
					chromedp.Focus(`#new-job button[type="submit"]`, chromedp.ByQuery), chromedp.KeyEvent(kb.Enter),
					chromedp.WaitVisible(fmt.Sprintf(`a[href="/ui/jobs/%d/edit"]`, i+1), chromedp.ByQuery),
				); err != nil {
					t.Fatal(err)
				}
				def, err := st.JobDefByID(context.Background(), int64(i+1))
				if err != nil || def.Params["sensitive"] != mode {
					t.Fatalf("saved mode: %v %v", def.Params, err)
				}
			}
		})
	}
}
