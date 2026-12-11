package routeros

import (
	"context"
	"strings"
	"testing"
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

func TestFirmwareReadbackOnCHR(t *testing.T) {
	for _, board := range []string{"CHR", "CHR QEMU Standard PC (i440FX + PIIX, 1996)", "x86"} {
		r := &recordingRunner{fail: map[string]bool{"/system/routerboard/print": true}, out: map[string]string{"/system/resource/print": " board-name: " + board + "\n version: 7.25\n uptime: 1h"}}
		status, err := (&session{runner: r}).FirmwareStatus(context.Background())
		if err != nil || status.Supported {
			t.Fatalf("CHR firmware result %+v %v", status, err)
		}
	}
}
