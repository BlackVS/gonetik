package routeros

import (
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
)

// Record what reached the SSH peer independently of the command logger.
func dnsSSH(t *testing.T) (*session, func(...string)) {
	t.Helper()
	var mu sync.Mutex
	var commands []string
	target := commandSSH(t, "", false, func(cmd string) string {
		mu.Lock()
		defer mu.Unlock()
		commands = append(commands, cmd)
		switch {
		case strings.HasPrefix(cmd, ":put [:len"):
			return "0"
		case strings.HasPrefix(cmd, ":put [:resolve"):
			return "192.0.2.1"
		default:
			return "APPLIED"
		}
	})
	var logs strings.Builder
	d := Driver{Logger: slog.New(slog.NewTextHandler(&logs, nil))}
	s, err := d.Dial(t.Context(), target)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if !strings.Contains(logs.String(), "/system/identity/print") {
		t.Fatal("ordinary command logging is inactive")
	}
	before := logs.Len()
	return s.(*session), func(want ...string) {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		if !slices.Equal(commands, want) {
			t.Fatalf("SSH commands %q, want %q", commands, want)
		}
		commands = nil
		if logs.Len() != before {
			t.Fatal("unexpected ordinary command log entry")
		}
	}
}

func TestDNSProbeSSH(t *testing.T) {
	s, check := dnsSSH(t)
	maxName := strings.Repeat("abc.", 62) + "abcde"
	for _, tc := range []struct{ name, quoted string }{
		{`host"$\name.test`, `"host\"\$\\name.test"`},
		{maxName, `"` + maxName + `"`},
	} {
		cache, answer := s.ProbeDNS(t.Context(), tc.name)
		check(`:put [:len [/ip dns cache find where name=`+tc.quoted+`]]`,
			`:put [:resolve domain-name=`+tc.quoted+` type=ipv4]`)
		if cache != "0" || answer != "192.0.2.1" {
			t.Fatal("unexpected probe response")
		}
	}
	for _, name := range []string{maxName + "x", "bad\nname.test"} {
		cache, answer := s.ProbeDNS(t.Context(), name)
		check()
		if cache != "" || answer != "" {
			t.Fatal("invalid input returned a result")
		}
	}
}
