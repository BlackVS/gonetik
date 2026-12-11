package routeros

import (
	"context"
	"testing"
)

func TestRebootPermissionRead(t *testing.T) {
	const command = `:put [/user/group/get [/user/get [find where name="service"] group] policy]`
	for _, tc := range []struct {
		out       string
		want, bad bool
	}{
		{"local;telnet;ssh;ftp;reboot;read;write;policy;test;winbox;password;web;sniff;sensitive;api;romon;rest-api", true, false},
		{"ssh;read;write;policy", false, false},
		{"ssh,read,write,reboot,policy", true, false},
		{"ssh,read,write,!reboot,policy", false, false},
		{"ssh,read,write", false, false},
		{"not enough permissions (9)", false, true},
		{"", false, true},
		{"reboot,unknown-policy", false, true},
	} {
		r := &recordingRunner{out: map[string]string{command: tc.out}}
		got, err := (&session{runner: r, username: "service"}).RebootPermitted(context.Background())
		if got != tc.want || (err != nil) != tc.bad {
			t.Fatalf("%q: %v %v", tc.out, got, err)
		}
	}
}
