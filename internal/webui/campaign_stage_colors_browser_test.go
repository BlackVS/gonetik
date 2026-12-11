//go:build browser

package webui

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/chromedp/chromedp"
)

func TestBrowserCampaignStageColors(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			h, s := userUI(t, time.Now())
			ctx := context.Background()
			id, err := s.CreateDevice(ctx, domain.Device{Name: "Progress demo", Address: "127.0.0.1"})
			if err != nil {
				t.Fatal(err)
			}
			campaign, err := s.CreateCampaign(ctx, domain.UpdateCampaign{Name: "Update progress", TargetVersion: "7.25.2", UpgradeFirmware: true, State: domain.CampaignPaused})
			if err != nil {
				t.Fatal(err)
			}
			if err = s.AddCampaignDevice(ctx, domain.CampaignDevice{CampaignID: campaign, DeviceID: id}); err != nil {
				t.Fatal(err)
			}
			srv := httptest.NewServer(h)
			defer srv.Close()
			alloc, cancel := chromedp.NewExecAllocator(ctx, append(chromedp.DefaultExecAllocatorOptions[:], chromedp.NoSandbox)...)
			defer cancel()
			ctx, cancel = chromedp.NewContext(alloc)
			defer cancel()
			ctx, cancel = context.WithTimeout(ctx, 75*time.Second)
			defer cancel()
			check := func(theme string, labels []string, tones []string) {
				t.Helper()
				labelJSON, _ := json.Marshal(labels)
				toneJSON, _ := json.Marshal(tones)
				expression := fmt.Sprintf(`(()=>{const labels=%s,tones=%s,nodes=[...document.querySelectorAll('.update-steps strong')]; if(nodes.length!==labels.length)return false;return nodes.every((n,i)=>{const probe=document.createElement('span');probe.style.color='var(--'+tones[i]+')';document.body.append(probe);const expected=getComputedStyle(probe).color;probe.remove();return n.textContent===labels[i] && getComputedStyle(n).color===expected}) && document.documentElement.scrollWidth<=innerWidth})()`, labelJSON, toneJSON)
				if err := chromedp.Run(ctx, chromedp.Evaluate(fmt.Sprintf(`document.documentElement.dataset.theme=%q`, theme), nil), chromedp.Poll(expression, nil)); err != nil {
					t.Fatal(err)
				}
			}
			for _, theme := range []string{"dark", "light"} {
				if err = s.SetCampaignDevice(ctx, campaign, id, domain.CDVerifying, "7.25.2", ""); err != nil {
					t.Fatal(err)
				}
				if err = chromedp.Run(ctx, chromedp.EmulateViewport(width, 900), chromedp.Navigate(fmt.Sprintf("%s/ui/campaigns/%d", srv.URL, campaign)), chromedp.WaitVisible(".update-steps", chromedp.ByQuery)); err != nil {
					t.Fatal(err)
				}
				check(theme, []string{"Completed", "Completed", "In progress", "Waiting"}, []string{"tile-ok", "tile-ok", "muted", "muted"})
				if err = s.SetCampaignDevice(ctx, campaign, id, domain.CDFailed, "7.25.2", "Synthetic verification failure"); err != nil {
					t.Fatal(err)
				}
				// Exercise the same fragment swap used by campaign events and polling.
				if err = chromedp.Run(ctx, chromedp.Evaluate(fmt.Sprintf(`htmx.ajax('GET','/ui/campaigns/%d/devices-fragment',{target:'#campaign-devices',swap:'outerHTML'})`, campaign), nil)); err != nil {
					t.Fatal(err)
				}
				check(theme, []string{"Completed", "Completed", "Failed", "Unconfirmed"}, []string{"tile-ok", "tile-ok", "tile-bad", "tile-warn"})
				if dir := os.Getenv("GONETIK_STAGE_SCREENSHOTS"); dir != "" {
					var png []byte
					if err = chromedp.Run(ctx, chromedp.FullScreenshot(&png, 90)); err != nil {
						t.Fatal(err)
					}
					if err = os.WriteFile(filepath.Join(dir, fmt.Sprintf("stages-%s-%d.png", theme, width)), png, 0600); err != nil {
						t.Fatal(err)
					}
				}
				if err = s.SetCampaignDevice(ctx, campaign, id, domain.CDAwaitingReboot, "7.25.2", ""); err != nil {
					t.Fatal(err)
				}
				if err = chromedp.Run(ctx, chromedp.Navigate(fmt.Sprintf("%s/ui/campaigns/%d", srv.URL, campaign)), chromedp.WaitVisible(".update-steps", chromedp.ByQuery)); err != nil {
					t.Fatal(err)
				}
				// SetCampaignDevice keeps the last verification stage; the firmware warning still wins.
				check(theme, []string{"Completed", "Completed", "In progress", "Awaiting manual reboot"}, []string{"tile-ok", "tile-ok", "muted", "tile-warn"})
			}
		})
	}
}
