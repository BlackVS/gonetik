package configaudit

import (
	"strings"
	"testing"
)

// A device at RouterOS defaults logs to memory and echo only, so it erases
// the explanation of its own reboot. RouterOS omits an all-default section
// from /export, so the ABSENCE of /system logging is itself the finding —
// staying quiet there would miss every untouched device, which is exactly
// the population this rule is for.
func TestOperabilityFlagsDefaultAndMemoryOnlyLogging(t *testing.T) {
	for _, tc := range []struct{ name, canon string }{
		{"section absent (all defaults)", "/ip address\nadd address=10.0.0.1/24 interface=ether1\n"},
		{"explicit memory/echo only", "/system logging\n" +
			"add action=memory topics=info\n" +
			"add action=memory topics=error\n" +
			"add action=echo topics=critical\n"},
		{"a persisting rule exists but is disabled", "/system logging\n" +
			"add action=memory topics=error\n" +
			"add action=disk topics=critical disabled=yes\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Run(tc.canon, RulesFor(CatOperability))
			if findingIDs(got)["logging-not-persisted"] == 0 {
				t.Fatalf("expected logging-not-persisted, got %v", findingIDs(got))
			}
			for _, f := range got {
				if f.RuleID == "logging-not-persisted" && f.Fix == "" {
					t.Error("a finding that only says 'this is wrong' leaves the operator where they started")
				}
			}
		})
	}
}

func TestOperabilityAcceptsPersistedLogging(t *testing.T) {
	for _, canon := range []string{
		"/system logging\nadd action=memory topics=info\nadd action=disk topics=error\n",
		"/system logging action\nadd name=remote remote=10.0.0.5 target=remote\n" +
			"/system logging\nadd action=remote topics=critical\n",
	} {
		got := Run(canon, RulesFor(CatOperability))
		if findingIDs(got)["logging-not-persisted"] > 0 {
			t.Errorf("logging is persisted, no finding expected; got %v for:\n%s", findingIDs(got), canon)
		}
	}
}

// A device with no time source stamps its crash dumps 1970, which is exactly
// why the test CCR's two dumps could not be tied to any observed reboot.
//
// But RouterOS also sets the clock from its cloud service, so testing the NTP
// client alone flagged a router whose clock was correct to the second. Only the
// absence of EVERY source is the medium finding — and "absence" means the
// export SAYS so, not that it stayed silent: an omitted `/ip cloud` section is
// the platform default, which is yes on hardware and no on a CHR free licence
// (verified on 7.23.1 and 7.24.2). The unshown case is a separate low finding.
func TestOperabilityFlagsUnsynchronisedClock(t *testing.T) {
	const cloudOff = "/ip cloud\nset update-time=no\n"

	if ids := findingIDs(Run(cloudOff, RulesFor(CatOperability))); ids["clock-not-synchronised"] == 0 {
		t.Fatalf("no NTP and cloud time explicitly disabled is genuinely sourceless; expected a finding, got %v", ids)
	}
	for name, canon := range map[string]string{
		"a bare config does not ESTABLISH sourcelessness": "/ip address\nadd address=10.0.0.1/24 interface=ether1\n",
		"NTP enabled, cloud off":                          cloudOff + "/system ntp client\nset enabled=yes servers=216.239.35.0\n",
		"NTP enabled, cloud untouched":                    "/system ntp client\nset enabled=yes servers=216.239.35.0\n",
	} {
		if ids := findingIDs(Run(canon, RulesFor(CatOperability))); ids["clock-not-synchronised"] > 0 {
			t.Errorf("%s: a time source is configured, so no finding is expected; got %v", name, ids)
		}
	}
}

// The category must be selectable by name, and must not drag in the others.
func TestOperabilityCategoryIsSelectable(t *testing.T) {
	cats, ok := ParseCategory("operability")
	if !ok || len(cats) != 1 || cats[0] != CatOperability {
		t.Fatalf("ParseCategory(operability) = %v, %v", cats, ok)
	}
	for _, r := range RulesFor(CatOperability) {
		if r.Category != CatOperability {
			t.Errorf("rule %s leaked into the operability selection (category %q)", r.ID, r.Category)
		}
	}
	if len(RulesFor(CatOperability)) == 0 {
		t.Fatal("no operability rules selected")
	}
}

// A logging rule's action= names an entry in /system logging action, which is
// commonly custom. Matching the literal names "disk"/"remote" told a device
// that ships every log to syslog to start doing what it already does — the
// false positive that trains people to ignore an audit.
func TestOperabilityResolvesCustomLoggingActions(t *testing.T) {
	const syslog = "/system logging action\n" +
		"add name=syslog remote=10.0.0.5 target=remote\n" +
		"/system logging\n" +
		"add action=syslog topics=error\n"
	if ids := findingIDs(Run(syslog, RulesFor(CatOperability))); ids["logging-not-persisted"] > 0 {
		t.Errorf("logs are shipped off-box via a custom action; no finding expected, got %v", ids)
	}

	// A custom action that lands in memory persists nothing, and must still
	// be caught.
	const toMemory = "/system logging action\n" +
		"add name=ringbuffer memory-lines=1000 target=memory\n" +
		"/system logging\n" +
		"add action=ringbuffer topics=error\n"
	if ids := findingIDs(Run(toMemory, RulesFor(CatOperability))); ids["logging-not-persisted"] == 0 {
		t.Errorf("a custom action targeting memory persists nothing; expected a finding, got %v", ids)
	}

	// An action the export does not define cannot be judged either way, and
	// an audit must not fire on what it could not establish.
	const unresolvable = "/system logging\nadd action=whatever topics=error\n"
	if ids := findingIDs(Run(unresolvable, RulesFor(CatOperability))); ids["logging-not-persisted"] > 0 {
		t.Errorf("an unresolvable action is not evidence of anything; expected silence, got %v", ids)
	}
}

// RouterOS's built-in `remote` action defaults to remote=0.0.0.0:514, and an
// all-default action section is omitted from /export — so a rule reading
// `action=remote` on an otherwise untouched device ships logs precisely
// nowhere while looking exactly like the fix.
func TestOperabilityRemoteNeedsASyslogHost(t *testing.T) {
	const noHost = "/system logging\nadd action=remote topics=critical\n"
	if ids := findingIDs(Run(noHost, RulesFor(CatOperability))); ids["logging-not-persisted"] == 0 {
		t.Errorf("remote with no syslog host persists nothing; expected a finding, got %v", ids)
	}

	const zeroHost = "/system logging action\nset 3 remote=0.0.0.0:514\n" +
		"/system logging\nadd action=remote topics=critical\n"
	if ids := findingIDs(Run(zeroHost, RulesFor(CatOperability))); ids["logging-not-persisted"] == 0 {
		t.Errorf("remote=0.0.0.0 is the default and reaches nothing; expected a finding, got %v", ids)
	}

	const withHost = "/system logging action\nadd name=remote remote=10.0.0.5:514 target=remote\n" +
		"/system logging\nadd action=remote topics=critical\n"
	if ids := findingIDs(Run(withHost, RulesFor(CatOperability))); ids["logging-not-persisted"] > 0 {
		t.Errorf("a real syslog host persists logs off-box; no finding expected, got %v", ids)
	}
}

// The forms RouterOS ACTUALLY emits for a modified built-in action. The
// earlier fix required both name= and target= on the line, which RouterOS
// never writes for a built-in: the identity is a positional or find
// reference and target= is unchanged, so it is omitted. That flagged a device
// shipping every log to a real syslog host — the false positive the previous
// fix existed to remove, reintroduced from the other side.
func TestOperabilityUnderstandsModifiedBuiltinActions(t *testing.T) {
	for name, canon := range map[string]string{
		"find default-name selector": "/system logging action\nset [ find default-name=remote ] remote=10.0.0.5\n" +
			"/system logging\nadd action=remote topics=error\n",
		"bare-word name reference": "/system logging action\nset remote remote=10.0.0.5\n" +
			"/system logging\nadd action=remote topics=error\n",
	} {
		if ids := findingIDs(Run(canon, RulesFor(CatOperability))); ids["logging-not-persisted"] > 0 {
			t.Errorf("%s: logs go to a real syslog host; no finding expected, got %v", name, ids)
		}
	}

	// The assertions above are satisfied by correct resolution AND by the
	// parser silently declining, which is how the bare-word case passed while
	// resolving nothing. This one can only pass if resolution actually happened:
	// `set remote ...` must complete the picture so the rules pointing at MEMORY
	// are judged, and judged as not persisting.
	const resolvedSoMemoryIsJudged = "/system logging action\nset remote remote=10.0.0.5\n" +
		"/system logging\nadd action=memory topics=error\n"
	if ids := findingIDs(Run(resolvedSoMemoryIsJudged, RulesFor(CatOperability))); ids["logging-not-persisted"] == 0 {
		t.Errorf("a bare-word reference must resolve, leaving the memory-only rules judgeable; silence means it did not. got %v", ids)
	}

	// An unknown bare word still resolves to nothing rather than being invented
	// into an action.
	const unknownWord = "/system logging action\nset whatever remote=10.0.0.5\n" +
		"/system logging\nadd action=memory topics=error\n"
	if ids := findingIDs(Run(unknownWord, RulesFor(CatOperability))); ids["logging-not-persisted"] > 0 {
		t.Errorf("`set whatever` names no known action, so the section is unread and the rule must stay silent. got %v", ids)
	}

	// The positional form, verbatim as a CCR1036 on 7.24.1 exported it after
	// `/system logging action set [find name=remote] remote=10.0.0.5`. This is
	// what RouterOS writes for a modified built-in — not one form among
	// several, THE form — so a parser that declines to identify it declines on
	// every correctly-configured device it will ever see.
	const positional = "/system logging action\nset 3 remote=10.0.0.5\n" +
		"/system logging\nadd action=remote topics=error\n"
	if ids := findingIDs(Run(positional, RulesFor(CatOperability))); ids["logging-not-persisted"] > 0 {
		t.Errorf("set 3 is the remote action and it has a real host; no finding expected, got %v", ids)
	}

	// And the case where resolving the index changes the verdict rather than
	// confirming it: a positional set on some other built-in leaves the rules
	// pointed at memory, which is a finding — previously swallowed, because an
	// unidentifiable line made the whole section unreadable.
	const positionalElsewhere = "/system logging action\nset 1 disk-lines-per-file=5000\n" +
		"/system logging\nadd action=memory topics=error\n"
	if ids := findingIDs(Run(positionalElsewhere, RulesFor(CatOperability))); ids["logging-not-persisted"] == 0 {
		t.Errorf("tuning the disk action does not make memory persist; expected a finding, got %v", ids)
	}

	// An index past the built-ins is a custom action whose identity the
	// ordering alone does not give. That one still declines.
	const beyondBuiltins = "/system logging action\nset 7 remote=10.0.0.5\n" +
		"/system logging\nadd action=memory topics=error\n"
	if ids := findingIDs(Run(beyondBuiltins, RulesFor(CatOperability))); ids["logging-not-persisted"] > 0 {
		t.Errorf("action 7 cannot be identified from ordering; expected silence, got %v", ids)
	}
}

// A property value is operator free text and cannot be scanned as structure.
// Canonicalisation sorts props alphabetically, so comment precedes target and
// a substring search read the target out of the comment.
func TestOperabilityDoesNotReadValuesOutOfComments(t *testing.T) {
	const trap = "/system logging action\n" +
		`add comment="use target=disk instead" name=ring target=memory` + "\n" +
		"/system logging\nadd action=ring topics=error\n"
	if ids := findingIDs(Run(trap, RulesFor(CatOperability))); ids["logging-not-persisted"] == 0 {
		t.Errorf("the action targets memory; the comment is not its target. got %v", ids)
	}
	if got := propValue(`add comment="use target=disk instead" name=ring target=memory`, "target"); got != "memory" {
		t.Errorf("propValue read %q out of the comment; want memory", got)
	}

	// Same mistake, one property along: the skip-disabled test searched the
	// whole line for `disabled=yes`. Alphabetical canonicalisation puts comment
	// before disabled, so a rule whose comment mentions it was skipped — and
	// the device's only persisting rule vanished from the audit's view.
	const disabledInComment = "/system logging\n" +
		`add action=disk comment="was disabled=yes until 2026" topics=critical` + "\n"
	if ids := findingIDs(Run(disabledInComment, RulesFor(CatOperability))); ids["logging-not-persisted"] > 0 {
		t.Errorf("this rule is enabled and writes to disk; the comment is not its state. got %v", ids)
	}
}

// The clock rules must both be reachable. Treating cloud time as equivalent to
// NTP fixed a real false positive and left `clock-not-synchronised` able to
// fire only on a device that had explicitly written update-time=no — so it
// could not fire on the CCR1036 whose 1970-stamped crash dumps are the reason
// the rule exists. A rule that cannot fire on its motivating case is dead.
func TestOperabilityClockRulesAreBothReachable(t *testing.T) {
	// No /ip cloud section: the export does not say what the other source is
	// doing, which is the shape of every default device — the committed CCR
	// export and both lab CHRs alike.
	const cloudDefault = "/system identity\nset name=router\n"
	ids := findingIDs(Run(cloudDefault, RulesFor(CatOperability)))
	if ids["clock-no-explicit-source"] == 0 {
		t.Errorf("no explicit source and the export cannot show the implicit one; expected the low finding, got %v", ids)
	}
	if ids["clock-not-synchronised"] > 0 {
		t.Errorf("a source IS configured, so the no-source finding overstates it; got %v", ids)
	}

	// Both off is the unambiguous case, and only that one claims no source.
	const bothOff = "/ip cloud\nset update-time=no\n"
	ids = findingIDs(Run(bothOff, RulesFor(CatOperability)))
	if ids["clock-not-synchronised"] == 0 {
		t.Errorf("no time source at all; expected the medium finding, got %v", ids)
	}
	if ids["clock-no-explicit-source"] > 0 {
		t.Errorf("cloud time is explicitly off, so the source is established as absent, not unshown. got %v", ids)
	}

	// An explicit NTP client settles it, and neither rule should speak.
	const withNTP = "/system ntp client\nset enabled=yes servers=10.0.0.1\n"
	ids = findingIDs(Run(withNTP, RulesFor(CatOperability)))
	if ids["clock-not-synchronised"] > 0 || ids["clock-no-explicit-source"] > 0 {
		t.Errorf("an explicit NTP server is a configured time source; expected silence, got %v", ids)
	}
}

// The clock helpers scanned their whole section body for "enabled=yes" and
// "update-time=no" — the identical substring-in-free-text trap that lineProps
// was written to eliminate for target=, sitting two functions below it. A
// comment is operator prose and cannot be read as structure.
func TestOperabilityClockHelpersDoNotReadStateOutOfComments(t *testing.T) {
	// The NTP client is OFF; only a comment says otherwise. Cloud time is
	// explicitly off too, so the device is genuinely sourceless.
	const ntpTrap = "/ip cloud\nset update-time=no\n" +
		"/system ntp client\n" +
		`set enabled=no servers=203.0.113.1 comment="was enabled=yes, disabled pending fix"` + "\n"
	if ids := findingIDs(Run(ntpTrap, RulesFor(CatOperability))); ids["clock-not-synchronised"] == 0 {
		t.Errorf("the NTP client is disabled; the comment is not its state. got %v", ids)
	}

	// Mirror image: cloud time is untouched (so not ruled out), and only a
	// comment mentions update-time=no. Claiming "no source at all" from that
	// would be reasoning from a fabricated fact.
	const cloudTrap = "/ip cloud\n" +
		`set ddns-enabled=yes comment="do not set update-time=no here"` + "\n"
	ids := findingIDs(Run(cloudTrap, RulesFor(CatOperability)))
	if ids["clock-not-synchronised"] > 0 {
		t.Errorf("update-time was never set to no; a comment saying so establishes nothing. got %v", ids)
	}
	if ids["clock-no-explicit-source"] == 0 {
		t.Errorf("no NTP client, cloud state unshown: expected the low finding, got %v", ids)
	}
}

// The syslog destination has to be parsed as an address, not split on the
// first colon — which is the character the other address family is made of.
//
// The accepted forms were read off RouterOS 7.23.1 rather than guessed:
// `remote=2001:db8::1` is stored BARE with the port in its own `remote-port`
// property, and `remote=10.0.0.5:514` is also accepted and stored verbatim.
// Both therefore reach an export.
func TestOperabilitySyslogHostHandlesEveryStoredForm(t *testing.T) {
	for _, tc := range []struct {
		remote   string
		persists bool
		why      string
	}{
		{"10.0.0.5", true, "a bare IPv4 address"},
		{"10.0.0.5:514", true, "IPv4 with the port appended, which RouterOS accepts"},
		{"2001:db8::1", true, "a bare IPv6 address, the form RouterOS stores"},
		{"::ffff:10.0.0.5", true, "an IPv6 address beginning with :: — cut to an empty host by the old split"},
		{"syslog.example.com", true, "a hostname, which an offline audit cannot call unreachable"},
		{"0.0.0.0", false, "the unspecified IPv4 address: the built-in default, which reaches nothing"},
		{"::", false, "the unspecified IPv6 address"},
		{"", false, "no destination at all"},
	} {
		got, known := logAction{target: "remote", remote: tc.remote}.persists()
		if !known {
			t.Errorf("remote=%q: target remote is recognised, so the answer must be established", tc.remote)
		}
		if got != tc.persists {
			t.Errorf("remote=%q persists()=%v, want %v (%s)", tc.remote, got, tc.persists, tc.why)
		}
	}
}

// RouterOS defines email and script targets besides the four this rule reasons
// about — `add name=mailer target=email` was accepted by a 7.23.1 CHR. An
// unrecognised target is not evidence of anything, and answering "does not
// persist" for one produced the sentence "every logging rule writes to memory
// or the console" about a device that mails its critical events out.
func TestOperabilityUnknownLogTargetIsNotAVerdict(t *testing.T) {
	if _, known := (logAction{target: "email"}).persists(); known {
		t.Error("target=email is not something this rule can judge; it must report unknown")
	}
	if _, known := (logAction{target: "disk"}).persists(); !known {
		t.Error("target=disk is established")
	}

	const emailOnly = "/system logging action\nadd name=alerts target=email\n" +
		"/system logging\nadd action=alerts topics=critical\nadd action=memory topics=info\n"
	if ids := findingIDs(Run(emailOnly, RulesFor(CatOperability))); ids["logging-not-persisted"] > 0 {
		t.Errorf("one rule ships critical events off-box by email; claiming everything writes to memory is false. got %v", ids)
	}
}

// An `add` with no target= cannot come from a device: RouterOS refuses to
// create a logging action without one ("missing value(s) of argument(s)
// target", verified on 7.23.1), so every add line in an export carries it. A
// line that still lacks one is unreadable, and the section is declined rather
// than guessed at.
func TestOperabilityAddWithoutTargetIsUnreadable(t *testing.T) {
	const noTarget = "/system logging action\nadd name=mystery memory-lines=1000\n" +
		"/system logging\nadd action=memory topics=error\n"
	if ids := findingIDs(Run(noTarget, RulesFor(CatOperability))); ids["logging-not-persisted"] > 0 {
		t.Errorf("the action section could not be read, so the rule must stay silent. got %v", ids)
	}
}

// The find-selector path was pinned only by an assertion that no finding fires,
// which silence satisfies exactly as well as correct resolution does. If both
// the selector branches broke, every device whose action section uses that
// syntax would drop out of the logging audit with the suite still green.
func TestOperabilityFindSelectorActuallyResolves(t *testing.T) {
	// Resolution must COMPLETE the picture, so the memory-only rules are judged.
	const resolved = "/system logging action\nset [ find default-name=remote ] remote=10.0.0.5\n" +
		"/system logging\nadd action=memory topics=error\n"
	if ids := findingIDs(Run(resolved, RulesFor(CatOperability))); ids["logging-not-persisted"] == 0 {
		t.Errorf("the selector must resolve, leaving the memory-only rule judgeable; silence means it did not. got %v", ids)
	}

	// The glued form RouterOS also accepts, where the bracket is attached.
	const glued = "/system logging action\nset [find default-name=remote] remote=10.0.0.5\n" +
		"/system logging\nadd action=memory topics=error\n"
	if ids := findingIDs(Run(glued, RulesFor(CatOperability))); ids["logging-not-persisted"] == 0 {
		t.Errorf("the glued selector form must resolve too. got %v", ids)
	}
}

// Severity is declared twice — once in OperabilityRules and again in each
// Finding literal — and the literal wins. Nothing checked that the two agree,
// so flipping one silently changed the audit summary counts and every device
// fingerprint, re-notifying the whole fleet, with no test failing.
func TestOperabilitySeveritiesAreWhatTheRulesDeclare(t *testing.T) {
	declared := map[string]Severity{}
	for _, r := range OperabilityRules() {
		declared[r.ID] = r.Severity
	}
	fixtures := []string{
		"/ip address\nadd address=10.0.0.1/24 interface=ether1\n",
		"/ip cloud\nset update-time=no\n",
		"/system logging\nadd action=memory topics=error\n",
	}
	seen := map[string]bool{}
	for _, canon := range fixtures {
		for _, f := range Run(canon, RulesFor(CatOperability)) {
			want, ok := declared[f.RuleID]
			if !ok {
				t.Errorf("finding %s is not declared by any operability rule", f.RuleID)
				continue
			}
			if f.Severity != want {
				t.Errorf("%s reports severity %q but its rule declares %q — the summary counts and the change fingerprint both read the finding",
					f.RuleID, f.Severity, want)
			}
			seen[f.RuleID] = true
		}
	}
	for id := range declared {
		if !seen[id] {
			t.Errorf("rule %s never fired across the fixtures, so its severity is unchecked", id)
		}
	}
}

// The NTP client exports as `set enabled=yes` with its servers in a SEPARATE
// submenu — `/system ntp client servers` / `add address=...` — verified on
// 7.24.2. Fixtures written as `set enabled=yes servers=1.2.3.4` describe a
// shape the device does not emit.
func TestOperabilityReadsTheRealNTPExportShape(t *testing.T) {
	const real = "/system ntp client\nset enabled=yes\n" +
		"/system ntp client servers\nadd address=192.0.2.1\n" +
		"/system logging\nadd action=disk topics=error\n"
	ids := findingIDs(Run(real, RulesFor(CatOperability)))
	if ids["clock-not-synchronised"] > 0 || ids["clock-no-explicit-source"] > 0 {
		t.Errorf("an enabled NTP client is a configured time source in the shape the device exports; got %v", ids)
	}
}

// The finding must describe THIS device. A rule reading action=remote with the
// built-in's own 0.0.0.0 default is not "writing to memory or the console",
// and an audit disprovable at a glance stops being read.
func TestOperabilityExplainsTheActualFailure(t *testing.T) {
	const explicitUnspecified = "/system logging action\nset 3 remote=0.0.0.0\n" +
		"/system logging\nadd action=remote topics=error\n" +
		"/system ntp client\nset enabled=yes\n"
	found := Run(explicitUnspecified, RulesFor(CatOperability))
	var msg string
	for _, f := range found {
		if f.RuleID == "logging-not-persisted" {
			msg = f.Message
		}
	}
	if msg == "" {
		t.Fatalf("a remote action with an unspecified host persists nothing; expected a finding, got %+v", found)
	}
	if strings.Contains(msg, "every logging rule writes to memory or the console") {
		t.Errorf("the device has an action=remote rule on screen; this message contradicts it: %q", msg)
	}
	if !strings.Contains(msg, "syslog host") {
		t.Errorf("the message should name the actual failure — an unset syslog host: %q", msg)
	}
}

// A rule's topic list is deliberately NOT judged. Three thresholds were tried
// (any comma, two positives, three) and the rig disproved each: `/log print` on
// a 7.24.2 CHR shows its most common message class carrying three topics at
// once — `system;info;account`, 23 of them — plus `script;error;debug` and
// `system;error;critical`. A device logging those to disk persists a great deal,
// and every version of the check called it "matches almost nothing".
func TestOperabilityDoesNotJudgeTopicBreadth(t *testing.T) {
	for _, topics := range []string{
		"critical",
		"info,!poe-out",
		"dhcp,error",
		"system,info,account",
		"route,ospf,debug",
		"critical,error,warning",
	} {
		canon := "/system logging\nadd action=disk topics=" + topics + "\n" +
			"/system ntp client\nset enabled=yes\n"
		if ids := findingIDs(Run(canon, RulesFor(CatOperability))); ids["logging-not-persisted"] > 0 {
			t.Errorf("topics=%q writes to disk and survives a reboot; whether that combination matches much is not something an export establishes. got %v", topics, ids)
		}
	}
}

// Every rule disabled is a device that writes nowhere, and saying "every
// logging rule writes to memory or the console" about it is refutable from the
// lines directly above the finding.
func TestOperabilityExplainsAllRulesDisabled(t *testing.T) {
	const allOff = "/system logging\n" +
		"add action=disk topics=critical disabled=yes\n" +
		"add action=disk topics=error disabled=yes\n" +
		"/system ntp client\nset enabled=yes\n"
	var msg string
	for _, f := range Run(allOff, RulesFor(CatOperability)) {
		if f.RuleID == "logging-not-persisted" {
			msg = f.Message
		}
	}
	if msg == "" {
		t.Fatal("disabled rules persist nothing; expected a finding")
	}
	if !strings.Contains(msg, "disabled") {
		t.Errorf("the rules are switched off and the message should say so: %q", msg)
	}
}
