package routeros

import (
	"context"
	"strings"
	"testing"
)

func updatePrint(channel, installed, latest, status string) string {
	return "                  channel: " + channel + "\n" +
		"        installed-version: " + installed + "\n" +
		"           latest-version: " + latest + "\n" +
		"                   status: " + status + "\n"
}

func updateRunner(print string) *recordingRunner {
	return &recordingRunner{out: map[string]string{
		"/system/package/update/print":             print,
		"/system/package/update/check-for-updates": "",
		"/system/package/update/set":               "",
		"/system/routerboard/print":                "       routerboard: no\n",
	}}
}

func TestReadUpdateStateDoesNotCheckOrSelectChannel(t *testing.T) {
	r := updateRunner(updatePrint("stable", "7.25.2", "7.25.2", ""))
	s := &session{runner: r}
	info, err := s.ReadUpdateState(context.Background())
	if err != nil || info.Channel != "stable" || info.Installed != "7.25.2" {
		t.Fatalf("%+v %v", info, err)
	}
	if len(r.seen) != 1 || r.seen[0] != "/system/package/update/print" {
		t.Fatalf("preview issued extra commands: %v", r.seen)
	}
	r.out["/system/package/update/print"] = updatePrint("", "7.25.2", "", "")
	if _, err := s.ReadUpdateState(context.Background()); err == nil {
		t.Fatal("missing source channel accepted")
	}
}

// A release chain is a deliberate operator choice: long-term takes only
// critical fixes. Checking for updates must not change it — this used to set
// channel=stable whenever the caller named none.
func TestCheckUpdateWithNoChannelDoesNotTouchTheDevice(t *testing.T) {
	r := updateRunner(updatePrint("long-term", "6.49.21", "6.49.21", "System is already up to date"))
	s := &session{runner: r}

	info, err := s.CheckUpdate(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if r.ran("/system/package/update/set") {
		t.Errorf("a check with no channel wrote to the device: %v", r.seen)
	}
	// It must still actually check, not just read cached state back.
	if !r.ran("/system/package/update/check-for-updates") {
		t.Errorf("no check was issued, so this reports stale state as fresh: %v", r.seen)
	}
	if info.Channel != "long-term" {
		t.Errorf("the device is on long-term and the check must report that, got %q", info.Channel)
	}
	if info.Installed != "6.49.21" {
		t.Errorf("installed = %q, want 6.49.21", info.Installed)
	}
}

// Asking for the chain the device is already on is not a change, so it must
// not be written either.
func TestCheckUpdateDoesNotRewriteTheChainItIsAlreadyOn(t *testing.T) {
	r := updateRunner(updatePrint("long-term", "6.49.21", "6.49.21", "System is already up to date"))
	s := &session{runner: r}

	if _, err := s.CheckUpdate(context.Background(), "long-term"); err != nil {
		t.Fatal(err)
	}
	if r.ran("/system/package/update/set") {
		t.Errorf("the device was already on long-term; setting it again is a needless write: %v", r.seen)
	}
}

// Naming a DIFFERENT chain is a real thing an operator may want, and it still
// switches the device — it just has to be asked for.
func TestCheckUpdateWithAnExplicitChannelStillSwitches(t *testing.T) {
	r := updateRunner(updatePrint("long-term", "6.49.21", "6.49.21", "System is already up to date"))
	s := &session{runner: r}

	if _, err := s.CheckUpdate(context.Background(), "testing"); err != nil {
		t.Fatal(err)
	}
	var set string
	for _, c := range r.seen {
		if strings.HasPrefix(c, "/system/package/update/set") {
			set = c
		}
	}
	if set == "" {
		t.Fatalf("an explicitly named channel must be set on the device: %v", r.seen)
	}
	if !strings.Contains(set, "testing") {
		t.Errorf("set the wrong channel: %q", set)
	}
}

// "A version is available" is not "a NEWER version is available". MikroTik
// documents switching to an older chain as the way to downgrade, so on a
// device whose chain offers an older build the previous string inequality
// (latest != installed) called a DOWNGRADE an update — and the campaign path
// installs an available update unattended, rebooting the router.
func TestUpdateAvailableMeansNewerNotDifferent(t *testing.T) {
	for _, tc := range []struct {
		name              string
		installed, latest string
		deviceSays        bool
		want              bool
	}{
		{"a newer build is an update", "7.23.1", "7.24.2", true, true},
		{"the same build is not", "7.24.2", "7.24.2", false, false},
		{"an OLDER build is a downgrade, not an update", "7.20.1", "6.49.21", true, false},
		{"an older patch on the same train is still a downgrade", "7.24.2", "7.24.1", true, false},
		{"nothing offered is not an update", "7.24.2", "", true, false},
		{"a version we cannot place falls back to the device's own verdict", "7.24.2", "custom-build", true, true},
		{"and does not invent one when the device says no", "7.24.2", "custom-build", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := updateAvailable(tc.installed, tc.latest, tc.deviceSays); got != tc.want {
				t.Errorf("updateAvailable(%q, %q, deviceSays=%v) = %v, want %v",
					tc.installed, tc.latest, tc.deviceSays, got, tc.want)
			}
		})
	}
}

// The whole point of the comparison is that it overrides the device on the
// dangerous direction: RouterOS reports the offer, gonetik decides whether it
// is an upgrade.
func TestCheckUpdateRefusesToCallADowngradeAnUpdate(t *testing.T) {
	r := updateRunner(updatePrint("long-term", "7.20.1", "6.49.21", "New version is available"))
	s := &session{runner: r}

	info, err := s.CheckUpdate(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if info.Available {
		t.Errorf("6.49.21 is older than the installed 7.20.1: offering it as an update sends an "+
			"unattended campaign into a major-version downgrade and reboot (%+v)", info)
	}
	if info.Latest != "6.49.21" {
		t.Errorf("the offer itself must still be reported so an operator can see it, got %q", info.Latest)
	}
}

func TestUpdateAvailablePrereleaseNumericOrder(t *testing.T) {
	for _, prefix := range []string{"beta", "rc"} {
		if updateAvailable("7.25"+prefix+"10", "7.25"+prefix+"9", true) {
			t.Fatal("older prerelease offered as update")
		}
		if !updateAvailable("7.25"+prefix+"9", "7.25"+prefix+"10", true) {
			t.Fatal("newer prerelease rejected")
		}
	}
}
