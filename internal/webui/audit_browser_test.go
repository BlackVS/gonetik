//go:build browser

package webui

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/chromedp/chromedp"
)

func TestBrowserAuditTimestamp(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			ctx, _ := browserOpen(t, width, 900, "/ui/audit?actor=fixture", func(s *sqlite.Store) {
				err := s.AppendAudit(context.Background(), domain.AuditEntry{Actor: "fixture", Action: "device.doh.repair", Mutating: true, Detail: `{"note":"` + strings.Repeat("long detail ", 40) + `"}`})
				if err != nil {
					t.Fatal(err)
				}
			})
			var ok bool
			if err := chromedp.Run(ctx, chromedp.Evaluate(`(()=>{
    const table=document.querySelector("#w-audit"), row=table.querySelector("tbody tr");
    const range=document.createRange();
    range.selectNodeContents(row.cells[0]);
    return row.cells[1]?.textContent==="fixture" && row.cells[0].textContent.length===16 && range.getClientRects().length===1 &&
     document.documentElement.scrollWidth<=innerWidth && (innerWidth>400 || table.scrollWidth>table.clientWidth);
   })()`, &ok)); err != nil {
				t.Fatal(err)
			}
			if !ok {
				t.Fatal("audit timestamp wrapped, fixture missing or overflow outside table")
			}
		})
	}
}
