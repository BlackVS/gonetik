package configaudit

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/snapshot"
)

func TestDoHVerification(t *testing.T) {
	const global = "/ip dns\nset use-doh-server=\"https://private.invalid/path?token=private\""
	const forward = "/ip dns forwarders\nadd name=private doh-servers=https://private.invalid/path,https://other.invalid/query"
	const off = "doh-verification-disabled"
	const review = "doh-verification-unknown"
	for _, tc := range []struct{ name, version, raw, want string }{
		{"unused", "7.24.2", "/ip dns\nset verify-doh-cert=no servers=1.1.1.1", ""},
		{"empty", "7.24.2", "/ip dns\nset use-doh-server=\"\"\n/ip dns forwarders\nadd doh-servers=\"\" verify-doh-cert=no", ""},
		{"regular forwarder", "7.24.2", `/ip dns forwarders
add comment="private \" doh-servers=x verify-doh-cert=no" dns-servers=1.1.1.1`, ""},
		{"default global", "7.24.2 (stable)", global, off},
		{"documented global", "7.26", global, off},
		{"unsupported version", "7.25.2", global, review},
		{"prerelease", "7.26rc1", global, review},
		{"yes", "", global + " verify-doh-cert=yes", ""},
		{"explicit no", "", global + " verify-doh-cert=\"no\"", off},
		{"default forwarder", "7.24.2", forward, ""},
		{"unknown default", "", forward, review},
		{"unknown flag", "7.26", forward + " verify-doh-cert=maybe", review},
		{"duplicate flag", "7.26", forward + " verify-doh-cert=yes verify-doh-cert=no", review},
		{"disabled", "", forward + " disabled=\"yes\" verify-doh-cert=no", ""},
		{"ambiguous disabled", "7.26", forward + " disabled=maybe verify-doh-cert=no", review},
		{"quoted flag", "", forward + " verify-doh-cert=\"yes\"", ""},
		{"wrapped", "7.26", forward + " \\\n    disabled=no verify-doh-cert=no", off},
		{"escaped comment", "7.26", forward + ` comment="private \" disabled=yes verify-doh-cert=yes" verify-doh-cert=no`, off},
		{"mixed", "7.24.2", global + "\n" + forward + " verify-doh-cert=no\nadd doh-servers=https://private.invalid verify-doh-cert=no", off + "," + off},
	} {
		t.Run(tc.name, func(t *testing.T) {
			canon := snapshot.Canonicalizer{}.Canonicalize(tc.raw).Text()
			var ids []string
			for _, f := range RunOn(canon, tc.version, DefaultRules()) {
				if !strings.HasPrefix(f.RuleID, "doh-") {
					continue
				}
				data, err := json.Marshal(f)
				if err != nil || strings.Contains(string(data), "private") || strings.Contains(string(data), "https://") || f.Fix == "" || f.Category != CatSecurity {
					t.Fatal("unsafe or incomplete guidance")
				}
				ids = append(ids, f.RuleID)
			}
			if strings.Join(ids, ",") != tc.want {
				t.Errorf("got %v, want %q", ids, tc.want)
			}
		})
	}
}
