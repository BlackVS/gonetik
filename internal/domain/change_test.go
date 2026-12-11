package domain

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// TestCredentialStringRedactsSecrets is a regression test: Credential must
// never leak secret material through fmt's default formatting, since a
// logging call that accidentally %v's a whole struct is an easy mistake.
func TestCredentialStringRedactsSecrets(t *testing.T) {
	c := Credential{ID: 1, Name: "lab", Username: "admin", Password: "s3cret", KeyPEM: []byte("-----BEGIN PRIVATE KEY-----"), KeyPass: "keypass"}
	for _, out := range []string{fmt.Sprintf("%v", c), fmt.Sprintf("%+v", c), fmt.Sprint(c)} {
		if strings.Contains(out, "s3cret") || strings.Contains(out, "PRIVATE KEY") || strings.Contains(out, "keypass") {
			t.Fatalf("Credential formatting leaked a secret: %s", out)
		}
		if !strings.Contains(out, "lab") || !strings.Contains(out, "admin") {
			t.Fatalf("Credential formatting dropped non-secret fields: %s", out)
		}
	}
}

func TestScriptLines(t *testing.T) {
	cases := []struct {
		name   string
		script string
		want   []string
	}{
		{"empty", "", nil},
		{"single line", "/ip dns set servers=1.1.1.1", []string{"/ip dns set servers=1.1.1.1"}},
		{
			"blank lines and comments dropped",
			"# header comment\n\n/ip pool add name=a ranges=10.0.0.1-10.0.0.9\n\n# trailing\n/ip dns set servers=1.1.1.1\n",
			[]string{"/ip pool add name=a ranges=10.0.0.1-10.0.0.9", "/ip dns set servers=1.1.1.1"},
		},
		{"comment-only script", "# just a comment\n# another\n", nil},
		{
			"leading/trailing whitespace trimmed",
			"  /ip dns set servers=1.1.1.1  \n\t/ip pool add name=a\t\n",
			[]string{"/ip dns set servers=1.1.1.1", "/ip pool add name=a"},
		},
		{"whitespace-only lines dropped", "\n   \n\t\n/ip dns set servers=1.1.1.1\n", []string{"/ip dns set servers=1.1.1.1"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := ChangePlan{Script: c.script}
			got := p.ScriptLines()
			if !reflect.DeepEqual(got, c.want) {
				t.Fatalf("ScriptLines(%q) = %#v, want %#v", c.script, got, c.want)
			}
		})
	}
}
