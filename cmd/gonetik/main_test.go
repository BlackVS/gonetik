package main

import (
	"bytes"
	"errors"
	"github.com/BlackVS/gonetik/internal/capability"
	"github.com/BlackVS/gonetik/internal/configaudit"
	"github.com/BlackVS/gonetik/internal/edition"
	"io"
	"regexp"
	"strings"
	"testing"
)

// TestRootCommandWiring pins the documented command tree (README + help
// text): every command path the docs promise must resolve. A rename or an
// accidentally dropped AddCommand shows up here without needing a device.
func TestRootCommandWiring(t *testing.T) {
	root := rootCmd()
	paths := []string{
		"serve",
		"token create", "token list", "token revoke",
		"device add", "device check", "device set-tags", "device remove", "device certificates",
		"device trust-hostkey", "device set-address",
		"group create", "group add-member", "group remove-member",
		"group list", "group show", "group delete",
		"credential list", "credential update", "credential delete",
		"audit config", "audit legacy", "audit list", "audit operability", "audit rules",
		"fact ack", "fact list", "fact remove",
		"fw import", "fw export", "fw show", "fw render", "fw simulate",
		"fw test", "fw lint", "fw revisions", "fw drift", "fw plan",
		"fw group add-member", "fw group remove-member",
		"fw zone bind", "fw zone unbind",
		"job add", "job list",
		"backup run", "backup binary run", "backup binary list", "backup alerts", "backup export",
		"restore",
		"update check", "update compliance",
		"update campaign create", "update campaign list", "update campaign status",
		"update campaign run", "update campaign resume", "update campaign abort",
		"change create", "change preview", "change apply",
		"change list", "change status", "change rollback",
		"wg analyze", "wg add-peer", "wg list",
		"wg disable-peer", "wg enable-peer", "wg remove-peer",
		"snapshot list", "snapshot diff", "snapshot export",
		"job add", "job list", "job enable", "job disable", "job delete", "job runs",
		"tui", "mcp",
		"key rotate",
	}
	for _, path := range paths {
		fields := strings.Fields(path)
		if edition.Current().Name == "community" && (fields[0] == "fw" || fields[0] == "change" || fields[0] == "wg") {
			refused := rootCmd()
			refused.SetArgs(fields)
			var missing *capability.Unavailable
			if !errors.As(refused.Execute(), &missing) {
				t.Errorf("missing command did not refuse: %s", path)
			}
			continue
		}
		cmd, _, err := root.Find(fields)
		if err != nil {
			t.Errorf("command %q: %v", path, err)
			continue
		}
		if cmd.Name() != fields[len(fields)-1] {
			t.Errorf("command %q resolved to %q instead", path, cmd.Name())
		}
	}
}

// TestSafetyFlagsExist pins the safety-relevant flags the docs promise on the
// destructive commands.
func TestSafetyFlagsExist(t *testing.T) {
	root := rootCmd()
	flags := map[string][]string{
		"change apply":    {"confirm", "force", "deadman", "require-watchdog"},
		"change rollback": {"confirm", "device"},
		"restore":         {"confirm"},
		"device add":      {"address", "username", "password", "key-file", "tags"},
		"device remove":   {"confirm", "keep-blobs"},
		"mcp":             {"allow-destructive"},
		"key rotate":      {"confirm"},
		// Every policy mutation is gated on the policy tests; --force is the
		// only way past a failing test and must stay an explicit flag.
		"fw import":              {"force"},
		"fw drift":               {"no-refresh"},
		"fw plan":                {"phase", "no-refresh", "force", "created-by"},
		"fw group add-member":    {"until", "comment", "force"},
		"fw group remove-member": {"force"},
		"fw zone bind":           {"interface", "subnet", "force"},
		"fw zone unbind":         {"interface", "subnet", "force"},
	}
	for path, names := range flags {
		if edition.Current().Name == "community" && (strings.HasPrefix(path, "fw ") || strings.HasPrefix(path, "change ")) {
			continue
		}
		cmd, _, err := root.Find(strings.Fields(path))
		if err != nil {
			t.Errorf("command %q: %v", path, err)
			continue
		}
		for _, name := range names {
			if cmd.Flags().Lookup(name) == nil {
				t.Errorf("command %q lost its --%s flag", path, name)
			}
		}
	}
}

// TestRootHelpExecutes runs the one CLI path that needs no store or device:
// --help must render without side effects.
func TestRootHelpExecutes(t *testing.T) {
	root := rootCmd()
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	root.SetArgs([]string{"--help"})
	if err := root.Execute(); err != nil {
		t.Fatalf("--help: %v", err)
	}
}

// TestParseInt64RejectsTrailingGarbage is a regression test: parseInt64 used
// fmt.Sscan, which stops at the first token and reports no error about the
// rest — so `change apply "5 6" --confirm` silently applied plan 5. These ids
// choose which devices a destructive, reboot-causing operation runs against;
// an id the user did not type must be an error, not a guess.
func TestParseInt64RejectsTrailingGarbage(t *testing.T) {
	for _, bad := range []string{"5 6", "5abc", "5.9", "", "abc", "5,6"} {
		if v, err := parseInt64(bad); err == nil {
			t.Errorf("parseInt64(%q) = %d, want an error", bad, v)
		}
	}
	for in, want := range map[string]int64{"5": 5, " 42 ": 42, "-1": -1} {
		got, err := parseInt64(in)
		if err != nil {
			t.Errorf("parseInt64(%q): %v", in, err)
		} else if got != want {
			t.Errorf("parseInt64(%q) = %d, want %d", in, got, want)
		}
	}
}

// `audit rules` claims to be THE list of what gonetik checks, and it prints a
// command to run each category. Category names and subcommand names are not
// the same set — the security category runs as `audit config` — so the listing
// once told operators to run `gonetik audit security <device>`, which errors
// with `unknown command`.
//
// This RUNS the command and reads what it printed. An earlier version only
// checked that auditVerb returned a name the tree had, which passed happily
// while the listing printed the category name instead of calling auditVerb at
// all — the original bug, fully regressed and fully green.
func TestAuditRulesPrintsRunnableCommands(t *testing.T) {
	cfgPath := ""
	root := auditCmd(&cfgPath)
	registered := map[string]bool{}
	for _, sub := range root.Commands() {
		registered[sub.Name()] = true
	}

	// Separate buffers on purpose. Merged into one, this test cannot tell
	// which stream it read — and it passed happily while the entire listing
	// went to stderr, where a redirect or a pipe would have missed it.
	var stdout, stderr bytes.Buffer
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	root.SetArgs([]string{"rules"})
	if err := root.Execute(); err != nil {
		t.Fatalf("audit rules: %v", err)
	}
	printed := stdout.String()
	if stderr.Len() != 0 {
		t.Errorf("the listing must go to stdout so `audit rules > file` works; stderr got: %s", stderr.String())
	}
	if printed == "" {
		t.Fatal("nothing on stdout: a redirect or a pipe would get an empty file")
	}

	for _, c := range configaudit.Categories() {
		heading := strings.ToUpper(string(c))
		re := regexp.MustCompile(regexp.QuoteMeta(heading) + ` \(\d+ rules\) — gonetik audit (\S+) <device>`)
		m := re.FindStringSubmatch(printed)
		if m == nil {
			t.Errorf("category %q prints no runnable command in the listing:\n%s", c, printed)
			continue
		}
		// Whatever command it printed must be one that actually runs.
		if !registered[m[1]] {
			t.Errorf("the listing tells operators to run `gonetik audit %s <device>` for category %q, "+
				"but there is no such subcommand (have: %v)", m[1], c, registered)
		}
	}
}

// Every category the audit model declares must have a command that runs it.
// These are separate sources on purpose — configaudit owns the categories, the
// CLI owns its surface — so one added to either alone would be listable but
// unrunnable, or runnable but absent from the list.
func TestEveryAuditCategoryHasACommand(t *testing.T) {
	cfgPath := ""
	registered := map[string]bool{}
	for _, sub := range auditCmd(&cfgPath).Commands() {
		registered[sub.Name()] = true
	}
	for _, c := range configaudit.Categories() {
		verb := auditVerb(c)
		if verb == "" {
			t.Errorf("category %q has no entry in auditCategories, so nothing can run it", c)
			continue
		}
		if !registered[verb] {
			t.Errorf("category %q maps to subcommand %q, which is not registered (have: %v)", c, verb, registered)
		}
	}
}
