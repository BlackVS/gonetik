//go:build browser

package webui

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/jobs"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/chromedp/chromedp"
)

func TestBrowserSecurityTileColors(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		for _, populated := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d/populated=%v", width, populated), func(t *testing.T) {
				ctx, base := browserOpen(t, width, 900, "/ui/security", func(st *sqlite.Store) {
					if !populated {
						return
					}
					c := context.Background()
					id, err := st.CreateDevice(c, domain.Device{Name: "Synthetic", Address: "192.0.2.1"})
					if err != nil {
						t.Fatal(err)
					}
					at := time.Now().Add(-48 * time.Hour)
					report := jobs.DeviceSecurityReport{DeviceID: id, Version: "7.20", VersionKnown: true, TriageVersion: sqlite.SecurityTriageVersion, EvidenceClassified: true, CheckedAt: at, Affected: 1, Conflicts: 1, Declined: 1, Unavailable: 1, SourcesHealthy: true}
					body, err := json.Marshal(report)
					if err != nil {
						t.Fatal(err)
					}
					if err = st.SaveSecurityCheck(c, id, "7.20", at, 1, 3, 1, 1, 1, true, body); err != nil {
						t.Fatal(err)
					}
				})
				for _, theme := range []string{"light", "dark"} {
					if err := chromedp.Run(ctx, chromedp.Evaluate(`localStorage.setItem('gonetik-theme',`+fmt.Sprintf("%q", theme)+`)`, nil)); err != nil {
						t.Fatal(err)
					}
					for _, filter := range []string{"", "affected", "recheck", "conflicts", "unsupported", "unavailable"} {
						var failure string
						if err := chromedp.Run(ctx, chromedp.Navigate(base+"/ui/security?filter="+filter), chromedp.WaitVisible("h1", chromedp.ByQuery), chromedp.Evaluate(tileContrastCheck, &failure)); err != nil {
							t.Fatal(err)
						}
						if failure != "" {
							t.Fatalf("%s/%s: %s", theme, filter, failure)
						}
						var classes []string
						if err := chromedp.Run(ctx, chromedp.Evaluate(`Array.from(document.querySelectorAll('.security-filters .tile-n'), e=>e.className)`, &classes)); err != nil {
							t.Fatal(err)
						}
						want := []string{"tile-n", "tile-n ok", "tile-n ok", "tile-n ok", "tile-n ok", "tile-n ok"}
						if populated {
							want = []string{"tile-n", "tile-n bad", "tile-n warn", "tile-n warn", "tile-n warn", "tile-n warn"}
						}
						if fmt.Sprint(classes) != fmt.Sprint(want) {
							t.Fatalf("mapping: got %v want %v", classes, want)
						}
						if filter == "recheck" && os.Getenv("GONETIK_SCREENSHOT_DIR") != "" {
							var png []byte
							if err := chromedp.Run(ctx, chromedp.CaptureScreenshot(&png)); err != nil {
								t.Fatal(err)
							}
							name := fmt.Sprintf("tiles-%s-%d-%v.png", theme, width, populated)
							if err := os.WriteFile(filepath.Join(os.Getenv("GONETIK_SCREENSHOT_DIR"), name), png, 0600); err != nil {
								t.Fatal(err)
							}
						}
					}
					var failure string
					if err := chromedp.Run(ctx, chromedp.Navigate(base+"/ui/"), chromedp.WaitVisible("h1", chromedp.ByQuery), chromedp.Evaluate(tileContrastCheck, &failure)); err != nil {
						t.Fatal(err)
					}
					if failure != "" {
						t.Fatal(failure)
					}
					var mapping bool
					expectedAffected, expectedRecheck := "ok", "ok"
					if populated {
						expectedAffected, expectedRecheck = "bad", "warn"
					}
					script := fmt.Sprintf(`document.querySelector('a[href="/ui/security?filter=affected"] .tile-n').classList.contains(%q) && document.querySelector('a[href="/ui/security?filter=recheck"] .tile-n').classList.contains(%q)`, expectedAffected, expectedRecheck)
					if err := chromedp.Run(ctx, chromedp.Evaluate(script, &mapping)); err != nil {
						t.Fatal(err)
					}
					if !mapping {
						t.Fatal("dashboard Security mapping differs")
					}
				}
			})
		}
	}
}

// Measure rendered colors instead of asserting a particular palette. This catches
// regressions from either the number token or the selected tile background.
const tileContrastCheck = `(()=>{
 const luminance=c=>{const rgb=c.match(/[\d.]+/g).slice(0,3).map(Number).map(v=>{v/=255;return v<=.04045?v/12.92:Math.pow((v+.055)/1.055,2.4)});return rgb[0]*.2126+rgb[1]*.7152+rgb[2]*.0722};
 for(const n of document.querySelectorAll('.tile-n.ok,.tile-n.bad,.tile-n.warn,.tile-n.busy')){
  const a=luminance(getComputedStyle(n).color),b=luminance(getComputedStyle(n.closest('.tile')).backgroundColor);
  const ratio=(Math.max(a,b)+.05)/(Math.min(a,b)+.05);
  if(!Number.isFinite(ratio)||ratio<3)return n.className+' contrast '+ratio;
 }
 return '';
})()`
