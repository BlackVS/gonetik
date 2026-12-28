package routeros

import (
	"context"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/driver"
)

func TestFirmwareRebootPermissionRefusal(t *testing.T) {
	r := &recordingRunner{out: map[string]string{"/system/reboot": "not enough permissions (9) (/system/reboot; line 1)"}}
	err := (&session{runner: r}).Reboot(context.Background())
	if err == nil || !strings.Contains(err.Error(), "permissions") {
		t.Fatalf("reboot refusal lost: %v", err)
	}
}

func TestFirmwareReadback(t *testing.T) {
	for _, out := range []string{" routerboard: yes\n current-firmware: 7.25\n upgrade-firmware: 7.25.1", " routerboard: no", " routerboard: yes", "not enough permissions (9)"} {
		r := &recordingRunner{out: map[string]string{"/system/routerboard/print": out}}
		status, err := (&session{runner: r}).FirmwareStatus(context.Background())
		if strings.Contains(out, "current-firmware") {
			if err != nil || !status.Supported || status.Current != "7.25" {
				t.Fatalf("%+v %v", status, err)
			}
		} else if out == " routerboard: no" {
			if err != nil || status.Supported {
				t.Fatalf("%+v %v", status, err)
			}
		} else if err == nil {
			t.Fatal("unreadable firmware passed")
		}
	}
}

func TestFirmwarePlatformFallback(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		board, arch string
		unsupported bool
	}{
		{"CHR", "", true},
		{"CHR QEMU Standard PC (i440FX + PIIX, 1996)", "", true},
		{"x86", "", true},
		{"x86 QEMU Standard PC (i440FX + PIIX, 1996)", "x86_64", true},
		{" X86\tQEMU ", "", true},
		{"", " X86_64 ", true},
		{"PC", "x86", true},
		{"CCR2004", "arm64", false},
		{"x86test", "x86_64test", false},
		{"CHRtest", "", false},
		{"", "", false},
	} {
		t.Run(tc.board+"-"+tc.arch, func(t *testing.T) {
			r := &recordingRunner{fail: map[string]bool{"/system/routerboard/print": true},
				out: map[string]string{"/system/resource/print": " board-name: " + tc.board + "\n architecture-name: " + tc.arch + "\n version: 7.25\n uptime: 1h"}}
			s := &session{runner: r}
			facts, err := s.Facts(ctx)
			if err != nil || facts.FirmwareUnsupported != tc.unsupported {
				t.Errorf("facts unsupported=%v err=%v", facts.FirmwareUnsupported, err)
			}
			var info driver.UpdateInfo
			s.fillFirmware(ctx, &info)
			if info.FirmwareUnsupported != tc.unsupported {
				t.Errorf("update unsupported=%v", info.FirmwareUnsupported)
			}
			status, err := s.FirmwareStatus(ctx)
			if (err == nil) != tc.unsupported || status.Supported {
				t.Errorf("pre-stage status=%+v err=%v", status, err)
			}
			if s.UpgradeFirmware(ctx) == nil || strings.Contains(strings.Join(r.seen, "\n"), "/system/routerboard/upgrade") {
				t.Fatal("staging must require positive RouterBOARD evidence")
			}
		})
	}
}
