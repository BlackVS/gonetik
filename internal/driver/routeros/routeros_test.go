package routeros

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/driver"
)

// Synthetic RouterOS output keeps parsing coverage independent of the upstream
// live-router corpus, which contains operational data outside this product.
const syntheticResource = `  uptime: 25m44s
  version: 7.23.1 (stable)
  free-memory: 293.7MiB
  total-memory: 512.0MiB
  cpu: Common
  cpu-count: 2
  cpu-frequency: 2496MHz
  cpu-load: 7%
  architecture-name: x86_64
  board-name: CHR QEMU Standard PC (i440FX + PIIX, 1996)
  platform: MikroTik
`

// fakeRunner serves canned output by command prefix.
type fakeRunner struct {
	t   *testing.T
	out map[string]string
}

func (f fakeRunner) Run(_ context.Context, command string) (string, error) {
	for prefix, out := range f.out {
		if strings.HasPrefix(command, prefix) {
			return out, nil
		}
	}
	return "", fmt.Errorf("no canned output for %q", command)
}

func TestFactsFromGolden(t *testing.T) {
	s := &session{runner: fakeRunner{t, map[string]string{
		"/system/resource/print": syntheticResource,
		"/system/identity/print": "  name: example-router\n",
	}}}
	f, err := s.Facts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if f.OSVersion == "" || strings.Contains(f.OSVersion, " ") {
		t.Fatalf("version not parsed cleanly: %q", f.OSVersion)
	}
	if f.Identity == "" {
		t.Fatal("identity not parsed")
	}
	if f.Arch == "" || f.Uptime == 0 {
		t.Fatalf("facts incomplete: %+v", f)
	}
	// No routerboard fixture: CHR path — must not error, serial stays empty.
	if f.Serial != "" {
		t.Fatalf("unexpected serial: %q", f.Serial)
	}
}

func TestExportCommands(t *testing.T) {
	for sensitive, want := range map[bool]string{
		false: "/export",
		true:  "/export show-sensitive",
	} {
		s := &session{runner: fakeRunner{t, map[string]string{want: "# config"}}}
		out, err := s.Export(context.Background(), sensitive)
		if err != nil || out != "# config" {
			t.Fatalf("sensitive=%v: %q, %v", sensitive, out, err)
		}
	}
}

func TestExportRejectsPartialOutput(t *testing.T) {
	for _, sensitive := range []bool{false, true} {
		for _, marker := range []string{"#error exporting /private-menu (timeout)", "  #ERROR exporting /private-menu"} {
			s := &session{runner: fakeRunner{t, map[string]string{"/export": "/system identity\nset name=private-name\n" + marker + "\n/ip service\nset ssh disabled=no\n"}}}
			out, err := s.Export(context.Background(), sensitive)
			if err == nil || out != "" {
				t.Fatalf("partial export accepted: sensitive=%v", sensitive)
			}
			if strings.Contains(err.Error(), "private-") {
				t.Fatal("partial export leaked through error")
			}
		}
	}
}

func TestExportPreservesWrappedErrorText(t *testing.T) {
	text := "/system identity\nset name=\"prefix\\\n    #error-not-a-diagnostic\"\n"
	for _, sensitive := range []bool{false, true} {
		s := &session{runner: fakeRunner{t, map[string]string{"/export": text}}}
		out, err := s.Export(context.Background(), sensitive)
		if err != nil || out != text {
			t.Fatalf("valid wrapped export rejected: %v", err)
		}
	}
}

// recordingRunner tracks the commands it was asked to run and serves canned
// output (or a canned error) per prefix.
type recordingRunner struct {
	out  map[string]string
	fail map[string]bool // prefixes that return an error
	seen []string
}

func (r *recordingRunner) Run(_ context.Context, command string) (string, error) {
	r.seen = append(r.seen, command)
	for prefix := range r.fail {
		if strings.HasPrefix(command, prefix) {
			return "", fmt.Errorf("routeros: syntax error (line 1 column 20)")
		}
	}
	for prefix, out := range r.out {
		if strings.HasPrefix(command, prefix) {
			return out, nil
		}
	}
	return "", fmt.Errorf("no canned output for %q", command)
}

func (r *recordingRunner) ran(prefix string) bool {
	for _, c := range r.seen {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

// Boardless classification belongs to FirmwareStatus. A skipped write must
// never be reported as positively staged by UpgradeFirmware.
func TestUpgradeFirmwareRequiresActualWrite(t *testing.T) {
	for _, output := range []string{"", " routerboard: no", " routerboard: yes"} {
		r := &recordingRunner{out: map[string]string{"/system/routerboard/print": output, "/system/routerboard/upgrade": ""}}
		err := (&session{runner: r}).UpgradeFirmware(context.Background())
		want := output == " routerboard: yes"
		if (err == nil) != want || r.ran("/system/routerboard/upgrade") != want {
			t.Fatalf("%q: %v", output, err)
		}
	}
	r := &recordingRunner{out: map[string]string{"/system/routerboard/print": " routerboard: yes\n current-firmware: 7.23\n upgrade-firmware: 7.24"}}
	s := &session{runner: r}
	if fw, err := s.FirmwareStatus(context.Background()); err != nil || !fw.Supported {
		t.Fatalf("first read: %+v %v", fw, err)
	}
	r.fail = map[string]bool{"/system/routerboard/print": true}
	if err := s.UpgradeFirmware(context.Background()); err == nil || r.ran("/system/routerboard/upgrade") {
		t.Fatal("failed second probe acknowledged a write")
	}
}
func TestRegistered(t *testing.T) {
	d, err := driver.Get("routeros")
	if err != nil {
		t.Fatal(err)
	}
	if !d.Capabilities().Has(driver.CapConfigExport) {
		t.Fatal("routeros must declare CapConfigExport")
	}
}

// device-mode is a compromise indicator, so the only verdict this parse must
// never produce is "not flagged" from output that did not say so. RouterOS
// only began printing every feature and restriction in 7.17; before that the
// menu exists and print reports the mode alone, which is why presence of the
// property — not a non-empty parse — is what decides Known.
func TestDeviceModeNeverInventsUnflagged(t *testing.T) {
	for _, tc := range []struct {
		name    string
		out     string
		wantErr bool
		want    driver.DeviceMode
	}{{
		name: "7.17+ print, not flagged",
		out: "                mode: advanced\n" +
			"             flagged: no\n" +
			"    flagging-enabled: yes\n" +
			"           container: no\n",
		want: driver.DeviceMode{Known: true, Mode: "advanced", FlaggingEnabled: true,
			Features: map[string]bool{"container": false}},
	}, {
		name: "7.17+ print, flagged",
		out: "                mode: advanced\n" +
			"             flagged: yes\n" +
			"    flagging-enabled: yes\n",
		want: driver.DeviceMode{Known: true, Mode: "advanced", Flagged: true, FlaggingEnabled: true},
	}, {
		name:    "before 7.17: the mode prints, the flag does not",
		out:     "     mode: enterprise\n",
		wantErr: true,
	}, {
		name:    "nothing to parse",
		out:     "\n",
		wantErr: true,
	}} {
		t.Run(tc.name, func(t *testing.T) {
			s := &session{runner: fakeRunner{t, map[string]string{"/system/device-mode/print": tc.out}}}
			got, err := s.DeviceMode(context.Background())
			if tc.wantErr {
				if err == nil {
					t.Fatalf("no flagged property in the output, so the state is unknown; got %+v", got)
				}
				if got.Known {
					t.Fatalf("an unreadable state must not come back Known: %+v", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

// Facts swallows a device-mode failure by design — RouterOS 6 has none, and a
// backup must not fail because of it — but it must leave the state unknown
// rather than filling in an unflagged one.
func TestFactsLeavesDeviceModeUnknownWhenItCannotBeRead(t *testing.T) {
	s := &session{runner: fakeRunner{t, map[string]string{
		"/system/resource/print": syntheticResource,
		"/system/identity/print": "  name: example-router\n",
	}}}
	f, err := s.Facts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if f.Mode.Known || f.Mode.Flagged {
		t.Fatalf("device-mode was never read; it must stay unknown: %+v", f.Mode)
	}
}

func TestFactsFirmware(t *testing.T) {
	for _, tc := range []struct{ out, current, bundled string }{
		{" routerboard: yes\n current-firmware: 7.25.2\n upgrade-firmware: 7.25.3", "7.25.2", "7.25.3"},
		{" routerboard: yes\n current-firmware: 7.25.3", "7.25.3", ""},
		{" routerboard: no\n current-firmware: 7.25.2\n upgrade-firmware: 7.25.3", "", ""},
		{" routerboard: yes\n upgrade-firmware: 7.25.3", "", ""},
		{"", "", ""},
	} {
		out := map[string]string{"/system/resource/print": syntheticResource}
		if tc.out != "" {
			out["/system/routerboard/print"] = tc.out
		}
		s := &session{runner: fakeRunner{t, out}}
		f, err := s.Facts(context.Background())
		if err != nil || f.FirmwareCurrent != tc.current || f.FirmwareUpgrade != tc.bundled {
			t.Fatalf("%q: got %q/%q err=%v", tc.out, f.FirmwareCurrent, f.FirmwareUpgrade, err)
		}
	}
}

func TestBoardReadEvidence(t *testing.T) {
	for _, tc := range []struct {
		board, reply, current string
		unsupported           bool
	}{
		{"CCR", "", "", false}, {"CCR", "routerboard: yes\nupgrade-firmware: 7.26", "", false},
		{"CCR", "routerboard: NO", "", true}, {"CHR QEMU", "", "", true}, {"x86", "", "", true},
		{"CCR", "routerboard: yes\ncurrent-firmware: 7.25", "7.25", false},
	} {
		out := map[string]string{"/system/resource/print": " board-name: " + tc.board}
		if tc.reply != "" {
			out["/system/routerboard/print"] = " " + strings.ReplaceAll(tc.reply, "\n", "\n ")
		}
		s := &session{runner: fakeRunner{t, out}}
		f, err := s.Facts(context.Background())
		var u driver.UpdateInfo
		s.fillFirmware(context.Background(), &u)
		if err != nil || f.FirmwareUnsupported != tc.unsupported || u.FirmwareUnsupported != tc.unsupported || f.FirmwareCurrent != tc.current || u.FirmwareCurrent != tc.current {
			t.Fatalf("%+v: facts %+v, update %+v, err %v", tc, f, u, err)
		}
	}
}
