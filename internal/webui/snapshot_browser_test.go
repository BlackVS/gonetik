//go:build browser

package webui

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/chromedp"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/snapshot"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

func TestBrowserSnapshotLineEndings(t *testing.T) {
	const raw = "# exported config\r\n/interface list\r\nadd name=LAN\r\n\r\n# <script>alert(1)</script>\r\n"
	canonical := strings.ReplaceAll(raw, "\r\n", "\n")
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			var st *sqlite.Store
			ctx, base := browserOpen(t, width, 900, "/ui/snapshots/1", func(s *sqlite.Store) {
				st = s
				id, err := s.CreateDevice(context.Background(), domain.Device{Name: "line-ending-test", Address: "192.0.2.1"})
				if err != nil {
					t.Fatal(err)
				}
				_, err = s.InsertSnapshot(context.Background(), domain.ConfigSnapshot{DeviceID: id, TakenAt: time.Now(), SHA256: "fixture"}, snapshot.Compress(raw), snapshot.Compress(canonical))
				if err != nil {
					t.Fatal(err)
				}
			})
			for _, suffix := range []string{"", "?form=canonical"} {
				var text string
				var injected bool
				if err := chromedp.Run(ctx,
					chromedp.Navigate(base+"/ui/snapshots/1"+suffix),
					chromedp.WaitVisible(".device-data pre.conf", chromedp.ByQuery),
					chromedp.Evaluate(`document.querySelector('.device-data pre.conf').textContent`, &text),
					chromedp.Evaluate(`document.querySelector('.device-data pre.conf script') !== null`, &injected),
				); err != nil {
					t.Fatal(err)
				}
				if text != canonical || injected {
					t.Fatalf("view %q: text=%q, injected=%v", suffix, text, injected)
				}
			}
			rawZ, _, err := st.SnapshotBlobs(context.Background(), 1)
			if err != nil {
				t.Fatal(err)
			}
			stored, err := snapshot.Decompress(rawZ)
			if err != nil || stored != raw {
				t.Fatalf("stored export changed: %v", err)
			}
		})
	}
}

func TestBrowserSnapshotScroll(t *testing.T) {
	text := "/ip firewall filter\n" + strings.Repeat("add comment=\""+strings.Repeat("long configuration ", 100)+"END\"\n", 150)
	for _, width := range []int64{1280, 1024, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			ctx, base := browserOpen(t, width, 900, "/ui/snapshots/1", func(s *sqlite.Store) {
				id, err := s.CreateDevice(context.Background(), domain.Device{Name: "scroll-test", Address: "192.0.2.1"})
				if err != nil {
					t.Fatal(err)
				}
				_, err = s.InsertSnapshot(context.Background(), domain.ConfigSnapshot{DeviceID: id, TakenAt: time.Now(), SHA256: "fixture"}, snapshot.Compress(text), snapshot.Compress(text))
				if err != nil {
					t.Fatal(err)
				}
			})
			for _, suffix := range []string{"", "?form=canonical"} {
				var readable bool
				if err := chromedp.Run(ctx,
					chromedp.Navigate(base+"/ui/snapshots/1"+suffix),
					chromedp.WaitVisible(".device-data pre.conf", chromedp.ByQuery),
					chromedp.Evaluate(`(()=>{const p=document.querySelector('.device-data pre.conf');p.scrollIntoView({block:'end'});p.focus({preventScroll:true});p.scrollLeft=p.scrollWidth;const r=p.getBoundingClientRect();return p.scrollLeft>0 && p.scrollHeight>p.clientHeight && p.clientHeight<=innerHeight*.7 && r.right<=innerWidth && r.bottom<=innerHeight+1 && document.documentElement.scrollWidth<=innerWidth && document.activeElement===p;})()`, &readable),
				); err != nil {
					t.Fatal(err)
				}
				if !readable {
					var metrics string
					_ = chromedp.Run(ctx, chromedp.Evaluate(`JSON.stringify({width:innerWidth,page:document.documentElement.scrollWidth,pane:(()=>{const p=document.querySelector('.device-data pre.conf');return {left:p.scrollLeft,height:p.clientHeight,scrollHeight:p.scrollHeight,rect:p.getBoundingClientRect(),focus:document.activeElement===p}})(),wide:Array.from(document.querySelectorAll('body *')).filter(e=>e.getBoundingClientRect().right>innerWidth && !e.closest('pre')).map(e=>({tag:e.tagName,cls:e.className,rect:e.getBoundingClientRect()}))})`, &metrics))
					t.Log(metrics)
					t.Fatalf("view %q: configuration cannot be scrolled within the viewport", suffix)
				}
			}
		})
	}
}
