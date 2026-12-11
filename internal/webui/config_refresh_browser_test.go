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

	"github.com/BlackVS/gonetik/internal/configaudit"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/jobs"
	"github.com/BlackVS/gonetik/internal/snapshot"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/chromedp/chromedp"
)

func TestBrowserConfigRefreshHistoryAndChoice(t *testing.T) {
	for _, width := range []int64{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			ctx := context.Background()
			h, s := userUI(t, time.Now())
			id, err := s.CreateDevice(ctx, domain.Device{Name: "DEMO-Router", Address: "192.0.2.1"})
			if err != nil {
				t.Fatal(err)
			}
			if err = s.UpdateDeviceFacts(ctx, id, domain.Device{OSVersion: "7.24.2"}); err != nil {
				t.Fatal(err)
			}
			sid, err := s.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: id, OSVersion: "7.24.2", SHA256: "fixture", Reason: domain.ReasonManual}, snapshot.Compress("/ip service"), snapshot.Compress("/ip service"))
			if err != nil {
				t.Fatal(err)
			}
			rev, _ := s.ConfigCheckRevision(ctx, id)
			at := time.Now().Add(-time.Hour)
			report, _ := json.Marshal(jobs.ConfigAuditReport{SnapshotID: sid, OSVersion: "7.24.2", SnapshotTakenAt: at, SnapshotCheckedAt: at, Findings: []configaudit.Finding{{RuleID: "demo", Severity: configaudit.SevHigh, Message: "Historical finding remains visible"}}})
			if err = s.SaveConfigCheck(ctx, sqlite.ConfigCheck{DeviceID: id, Revision: rev, RulesVersion: sqlite.ConfigCheckRulesVersion, CheckedAt: at, ValidUntil: at.Add(24 * time.Hour), Complete: true, High: 1, Report: report}); err != nil {
				t.Fatal(err)
			}
			if err = s.RecordDeviceUpdateCheck(ctx, id, "7.25.2", "7.25.3", "stable", "7.25.2", "7.25.3", true); err != nil {
				t.Fatal(err)
			}
			if err = s.RecordConfigCheckAttempt(ctx, id, time.Now(), "The latest collection failed. Previous findings are retained."); err != nil {
				t.Fatal(err)
			}
			srv := httptest.NewServer(h)
			defer srv.Close()
			alloc, cancel := chromedp.NewExecAllocator(ctx, append(chromedp.DefaultExecAllocatorOptions[:], chromedp.NoSandbox)...)
			defer cancel()
			ctx, cancel = chromedp.NewContext(alloc)
			defer cancel()
			ctx, cancel = context.WithTimeout(ctx, 60*time.Second)
			defer cancel()
			if err = chromedp.Run(ctx, chromedp.EmulateViewport(width, 900), chromedp.Navigate(srv.URL+"/ui/security/config-checks/1"), chromedp.WaitVisible(".config-check-actions", chromedp.ByQuery), chromedp.Poll(`(()=>{const text=document.body.innerText;return text.includes('Historical finding remains visible') && text.includes('7.24.2') && text.includes('7.25.2') && text.includes('latest collection failed') && document.querySelector('.config-check-actions button').disabled && document.documentElement.scrollWidth<=innerWidth})()`, nil)); err != nil {
				t.Fatal(err)
			}
			if dir := os.Getenv("GONETIK_CONFIG_SCREENSHOTS"); dir != "" {
				var png []byte
				if err = chromedp.Run(ctx, chromedp.FullScreenshot(&png, 90)); err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(filepath.Join(dir, fmt.Sprintf("config-history-%d.png", width)), png, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err = chromedp.Run(ctx, chromedp.Navigate(srv.URL+"/ui/devices/1?tab=update"), chromedp.WaitVisible(`input[name="check_config_after_update"]`, chromedp.ByQuery), chromedp.Poll(`(()=>{const input=document.querySelector('input[name="check_config_after_update"]');return !input.checked && document.documentElement.scrollWidth<=innerWidth})()`, nil), chromedp.Click(`input[name="check_config_after_update"]`, chromedp.ByQuery), chromedp.Click(`#tab-upd form button.btn-warn`, chromedp.ByQuery), chromedp.WaitVisible("dialog[open]", chromedp.ByQuery), chromedp.Poll(`document.querySelector('dialog[open]').innerText.includes('collect a plain configuration backup and run Config checks')`, nil)); err != nil {
				t.Fatal(err)
			}
		})
	}
}
