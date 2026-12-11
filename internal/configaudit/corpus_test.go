package configaudit

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/snapshot"
)

// Real device exports, audited.
//
// Every operability bug so far came from the same place: the rules were
// written against my model of what RouterOS emits, and tested with fixtures
// I wrote to match that model. Both times the model was wrong in a way no
// hand-written fixture could reveal — a custom `action=syslog` the literal
// match missed, then a `set [ find default-name=remote ]` the name= match
// missed. A fixture cannot disagree with the belief that produced it.
//
// So the rules are also run over exports a real router actually produced.
// This does not assert particular findings — a real config is whatever it is
// — it asserts the things that must hold for ANY input, and it gives every
// future rule a body of genuine RouterOS syntax to meet.
//
// ADDING ONE is a snapshot export away, and is the most useful contribution
// to this package:
//
//	gonetik snapshot export <device> > internal/configaudit/testdata/exports/<model>.rsc
//
// Redact freely; only structure is read. GONETIK_AUDIT_CORPUS points at a
// directory of exports you would rather not commit.
func TestAuditRulesOverRealExports(t *testing.T) {
	dirs := []string{filepath.Join("testdata", "exports")}
	if d := os.Getenv("GONETIK_AUDIT_CORPUS"); d != "" {
		abs, err := filepath.Abs(d)
		if err != nil || !exists(abs) {
			// A corpus the operator named explicitly is not optional: a
			// relative path resolves against THIS package's directory, and
			// silently finding nothing is the failure this suite exists to
			// avoid making.
			cwd, _ := os.Getwd()
			t.Fatalf("GONETIK_AUDIT_CORPUS=%q not found (resolved from %s)", d, cwd)
		}
		dirs = append(dirs, abs)
	}

	var ran, discovered, executed int
	// Accumulated across the corpus and asserted after the loop. Deliberately
	// LOCAL: a package-level counter would carry over between runs, so under
	// `go test -count=2` the first run's findings would satisfy the second
	// run's floor even if every rule had gone silent.
	perCategory := map[Category]int{}
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			// The committed corpus is checked in and required: letting a missing
			// directory fall through to t.Skip is the silent-no-coverage failure
			// this file's header says it exists to prevent.
			t.Fatalf("read %s: %v", dir, err)
		}
		var found int
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".rsc") {
				found++
			}
		}
		if found == 0 {
			t.Fatalf("%s holds no .rsc exports, so it contributes no coverage", dir)
		}
		discovered += found
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".rsc") {
				continue
			}
			body, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			ran++
			t.Run(e.Name(), func(t *testing.T) {
				// Counted INSIDE the closure: t.Run is still called for a
				// filtered-out subtest, so counting around it cannot tell a full
				// run from a narrowed one.
				executed++
				checkAuditOnExport(t, e.Name(), string(body), perCategory)
			})
		}
	}
	t.Logf("audited %d real export(s)", ran)

	// A floor over the union is satisfied by the security rules alone, so if
	// every operability rule fell silent — exactly what a regression in
	// logActionTargets looks like — nothing would notice. Each category that
	// should fire somewhere in this corpus gets its own floor.
	// Only assert the floor when the loop actually covered every export it
	// found. Under `-run TestAuditRulesOverRealExports/chr-7.24.2.rsc` the
	// filter selects the one deliberately well-configured device, which yields
	// no operability findings by design — and a developer narrowing down a
	// single export would be told the rules are broken when nothing is.
	if executed < discovered {
		t.Logf("floor not asserted: %d of %d exports ran (filtered)", executed, discovered)
		return
	}
	for _, cat := range []Category{CatSecurity, CatOperability} {
		if perCategory[cat] == 0 {
			t.Errorf("no %s finding anywhere in the corpus; those rules have stopped producing verdicts on real exports", cat)
		}
	}
}

func checkAuditOnExport(t *testing.T, name, raw string, perCategory map[Category]int) {
	t.Helper()
	// Audit what PRODUCTION audits. The scheduled job stores a canonicalized
	// snapshot and audits that, and canonicalisation sorts properties
	// alphabetically, joins continuations and normalises line endings. Feeding
	// raw /export bytes meant the corpus never presented the shape the rules
	// actually see — including the comment-before-target ordering lineProps
	// exists to survive, which raw RouterOS output never produces.
	var cz snapshot.Canonicalizer
	canon := cz.Canonicalize(raw).Text()

	// The version is device truth printed on line 1; inventing one judged a
	// 7.23 device by rules gated at 7.24.
	version := exportVersion(raw)
	if version == "" {
		t.Fatalf("%s: no RouterOS version in the export banner, so version-gated rules cannot be judged", name)
	}

	findings := RunOn(canon, version, AllRules())
	// Without a floor, every assertion below sits in a loop over findings, and
	// a rule set that produced nothing at all would pass green.
	if len(findings) == 0 {
		t.Errorf("%s: the audit produced no findings whatsoever, which no real device export should", name)
	}
	// The per-category floor is corpus-WIDE, not per-file: one committed export
	// is a deliberately well-configured device that must produce nothing. It is
	// asserted after the loop, in the caller.
	perCategory[CatOperability] += len(RunOn(canon, version, RulesFor(CatOperability)))
	perCategory[CatSecurity] += len(RunOn(canon, version, RulesFor(CatSecurity)))

	seen := map[string]bool{}
	for _, f := range findings {
		// Every finding must be attributable and actionable. A finding with
		// no rule id cannot be acknowledged; one with no message cannot be
		// acted on; one in no category cannot be selected by `audit <cat>`.
		if f.RuleID == "" || f.Message == "" {
			t.Errorf("%s: finding is not actionable: %+v", name, f)
		}
		if f.Category != CatSecurity && f.Category != CatLegacy && f.Category != CatOperability {
			t.Errorf("%s: finding %s is in category %q, which no `audit` subcommand selects", name, f.RuleID, f.Category)
		}
		if f.Severity != SevHigh && f.Severity != SevMedium && f.Severity != SevLow {
			t.Errorf("%s: finding %s has severity %q", name, f.RuleID, f.Severity)
		}
		// A rule reporting the same thing twice on one device is noise that
		// makes an operator stop reading the list.
		key := f.RuleID + "|" + f.Message
		if seen[key] {
			t.Errorf("%s: finding %s is duplicated verbatim", name, f.RuleID)
		}
		seen[key] = true
	}

	// Running one category must produce exactly that category's findings, and
	// the three together must account for ALL of them — otherwise a rule that
	// fires under `gonetik audit` but not under `gonetik audit <its category>`
	// vanishes from the subcommand with nothing to say so.
	union := map[string]bool{}
	for _, cat := range Categories() {
		for _, f := range RunOn(canon, version, RulesFor(cat)) {
			if f.Category != cat {
				t.Errorf("%s: selecting %q returned a %q finding (%s)", name, cat, f.Category, f.RuleID)
			}
			union[f.RuleID+"|"+f.Message] = true
		}
	}
	for _, f := range findings {
		if !union[f.RuleID+"|"+f.Message] {
			t.Errorf("%s: finding %s appears in the full run but under no single category, so `audit <category>` omits it", name, f.RuleID)
		}
	}
}

// exportVersion reads the RouterOS version out of an export banner
// ("# 2026-09-06 10:19:40 by RouterOS 7.24.2").
var exportVersionRe = regexp.MustCompile(`by RouterOS ([0-9][0-9.]*)`)

func exportVersion(raw string) string {
	if m := exportVersionRe.FindStringSubmatch(raw); m != nil {
		return m[1]
	}
	return ""
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// A real export whose CORRECT verdict is known.
//
// The corpus test above asserts only what must hold for any input, which cannot
// catch a parser that reads real syntax wrongly — it would report a wrong
// finding just as structurally as a right one. This device was deliberately
// configured on the rig so the answer is not a matter of opinion: RouterOS
// 7.24.2 with three disk/remote logging rules, a syslog action carrying a real
// host, and an enabled NTP client. Nothing about its operability is wrong, so
// the operability rules must say nothing at all.
//
// It is also the only committed export that contains `/system logging action`,
// `/system logging` and `/system ntp client` — the three sections these rules
// parse. Every earlier bug here came from a fixture written from the same
// belief as the code; this file was written by the device.
func TestOperabilityIsSilentOnACorrectlyConfiguredDevice(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("testdata", "exports", "chr-7.24.2.rsc"))
	if err != nil {
		t.Fatal(err)
	}
	var cz snapshot.Canonicalizer
	canon := cz.Canonicalize(string(body)).Text()
	version := exportVersion(string(body))
	if version != "7.24.2" {
		t.Fatalf("this test reasons about a 7.24.2 export; the file declares %q", version)
	}

	// Guard: if the fixture ever loses the sections, this test silently stops
	// testing the parsers it exists for.
	for _, section := range []string{"/system logging action", "/system logging\n", "/system ntp client"} {
		if !strings.Contains(canon, section) {
			t.Fatalf("the export no longer contains %q, so this asserts nothing about the parsers", section)
		}
	}

	// Silence is not proof. checkLoggingPersisted returns nil on several
	// DECLINE paths too — an unresolvable action section, an unknown action
	// name, an unrecognised target — so breaking the positional parser would
	// make this device unreadable and the test would still pass. Assert first
	// that the section was actually understood.
	cfg := &Config{Canon: canon, Sections: snapshot.Sections(canon), OSVersion: version}
	targets, resolvable := logActionTargets(cfg)
	if !resolvable {
		t.Fatal("the action section was not understood, so any silence below means the parser gave up rather than agreed")
	}
	if got := targets["remote"].remote; got != "192.0.2.20" {
		t.Errorf("the built-in remote action resolves to %q, want 192.0.2.20 — `set 3 remote=...` is the form the device wrote", got)
	}

	findings := RunOn(canon, version, RulesFor(CatOperability))
	for _, f := range findings {
		t.Errorf("this device persists logs to disk AND to a syslog host, and has an NTP server: %s — %s", f.RuleID, f.Message)
	}

	// And the rule must still be capable of firing on this very file: strip the
	// persisting rules and it has to speak. Otherwise the silence above proves
	// only that the rule is mute.
	stripped := strings.ReplaceAll(canon, "action=disk", "action=memory")
	stripped = strings.ReplaceAll(stripped, "action=remote", "action=memory")
	if ids := findingIDs(RunOn(stripped, version, RulesFor(CatOperability))); ids["logging-not-persisted"] == 0 {
		t.Errorf("with every rule pointed at memory the audit must fire on this export; it stayed silent, so the silence above means nothing. got %v", ids)
	}

	// Strip ONLY the disk rules. The remaining `action=remote` rule must carry
	// the whole verdict, so the silence depends on the positional resolution of
	// `set 3 remote=...` AND on syslogHost reading 192.0.2.20 out of it. With
	// both kinds of rule stripped together, the disk rules alone explained the
	// silence and the remote path was never load-bearing in either direction.
	diskOnly := strings.ReplaceAll(canon, "action=disk", "action=memory")
	if ids := findingIDs(RunOn(diskOnly, version, RulesFor(CatOperability))); ids["logging-not-persisted"] > 0 {
		t.Errorf("the remote rule ships logs to a real syslog host and must carry the verdict alone; got %v", ids)
	}
}
