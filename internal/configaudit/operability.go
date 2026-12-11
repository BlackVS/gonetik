package configaudit

import (
	"net"
	"net/netip"
	"strings"
)

// Operability asks a question the other two categories do not: when this
// device misbehaves, will anyone be able to find out why?
//
// It exists because of a real morning. A CCR1036 rebooted itself repeatedly;
// every reboot wiped the log that would have explained it, because RouterOS
// logs to memory by default. Three separate diagnostic sessions were spent
// inferring from what survived — crash dumps with a 1970 timestamp, because
// NTP was not set either — when a single logging rule would have answered it
// outright. Nothing was misconfigured in a security sense and nothing was a
// fossil; the device was simply unable to account for itself.
//
// These rules are about that: not "is this device exposed" and not "is this
// config a relic", but "can it tell you what happened to it".

// OperabilityRules are the built-in operability checks.
func OperabilityRules() []Rule {
	return []Rule{
		{
			ID: "logging-not-persisted", Category: CatOperability, Severity: SevMedium,
			Description: "no logging rule survives a reboot, so a crash erases its own explanation",
			Check:       checkLoggingPersisted,
		},
		{
			ID: "clock-not-synchronised", Category: CatOperability, Severity: SevMedium,
			Description: "no time source at all, so every timestamp the device produces is unanchored",
			Check:       checkClockSynchronised,
		},
		{
			ID: "clock-no-explicit-source", Category: CatOperability, Severity: SevLow,
			Description: "no NTP client, so the clock depends on a source the export cannot show",
			Check:       checkNoExplicitTimeSource,
		},
	}
}

// builtinLogActions ship with RouterOS and are named after their target, so
// they need no lookup. Anything else is an entry in `/system logging action`
// whose target has to be resolved — a rule reading `action=syslog` says
// nothing on its own, and treating it as unpersisted told a device that ships
// every log off-box to start doing what it already does.
var builtinLogActions = map[string]string{
	"memory": "memory", "disk": "disk", "echo": "echo", "remote": "remote",
}

// logAction is what a logging rule's action= resolves to.
type logAction struct {
	target string
	remote string // the syslog host, for target=remote
}

// A note on input: every caller passes CANONICAL text — the scheduled job
// audits the stored canonical snapshot, and the corpus harness canonicalises
// before running. snapshot.Canonicalize rejoins RouterOS's backslash-wrapped
// lines and re-emits each entry on one line, so no line reaching these parsers
// ends in a continuation. A local rejoin here looked like defence in depth and
// was not: it could not fire on canonical input, and on raw CRLF input it did
// not work, because a trailing carriage return hid the backslash.
//
// logActionTargets maps every action name the device defines to its target.
// ok=false means the section modifies an action this parser cannot identify,
// and the caller must not judge the device either way.
//
// Requiring both `name=` and `target=` was wrong, and wrong in the direction
// that flags a correctly-configured device. RouterOS does not export a
// MODIFIED BUILT-IN that way: it writes `set 3 remote=10.0.0.5` or
// `set [ find default-name=remote ] remote=10.0.0.5`, where the identity is a
// positional or find reference and `target=` is unchanged and so omitted
// entirely. Skipping those lines left the built-in's empty host in place and
// reported a device shipping every log to syslog as persisting nothing.
func logActionTargets(c *Config) (map[string]logAction, bool) {
	out := map[string]logAction{}
	for k, v := range builtinLogActions {
		out[k] = logAction{target: v}
	}
	body, ok := c.Section("/system logging action")
	if !ok {
		return out, true
	}
	for line := range strings.SplitSeq(body, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "add") && !strings.HasPrefix(line, "set") {
			continue
		}
		props := lineProps(line)
		name := props["name"]
		if name == "" {
			// `set [ find default-name=remote ] ...` names the built-in inside
			// the selector.
			// `set [ find default-name=remote ] ...` — lineProps parses the
			// selector's own key=value, so the name arrives here as an ordinary
			// property. The glued form `[find default-name=remote]` leaves the
			// bracket attached, so it is trimmed rather than parsed twice.
			//
			// A raw scan of the line USED to run as a fallback here. It could
			// only ever fire on input lineProps had already declined to give a
			// default-name for — that is, on `default-name=` appearing inside a
			// quoted comment — so its sole live path was the free-text trap the
			// rest of this file exists to close.
			if sel := strings.TrimRight(props["default-name"], "]"); sel != "" {
				name = sel
			}
		}
		if name == "" {
			// A positional `set 3 remote=10.0.0.5` — which is what RouterOS
			// actually writes for a modified built-in, confirmed on a 7.24.1
			// CCR1036 rather than assumed. The four built-ins occupy indices
			// 0-3 in a fixed order (verified on the same device), and `add`
			// appends after them, so those four resolve exactly.
			if n, ok := positionalRef(line); ok && n < len(builtinLogOrder) {
				name = builtinLogOrder[n]
			}
		}
		if name == "" {
			// `set remote remote=10.0.0.5` — a bare-word reference to an action
			// by name. Only accepted when it names an action already known, so
			// `set whatever ...` still resolves to nothing rather than inventing
			// an entry out of an arbitrary token.
			if ref, ok := namedRef(line); ok {
				if _, known := out[ref]; known {
					name = ref
				}
			}
		}
		if name == "" {
			// Any other reference — an index past the built-ins, a `[ find ]`
			// on some other property — modifies SOMETHING this parser cannot
			// place. The picture is incomplete, so the rule stays silent
			// rather than judging a device on a section it could not read.
			return out, false
		}
		entry, existing := out[name]
		if t := props["target"]; t != "" {
			entry.target = t
		} else if !existing {
			// A new action with no target is not something we can place.
			return out, false
		}
		if rem, has := props["remote"]; has {
			entry.remote = rem
		}
		out[name] = entry
	}
	return out, true
}

// builtinLogOrder is the order RouterOS lists its four built-in logging
// actions in, so `set 3 remote=...` means the remote action.
//
// This is read off a device rather than off documentation: on a CCR1036
// running 7.24.1, `/system logging action` enumerates memory, disk, echo,
// remote in this order, and setting a syslog host on the remote action
// exported as exactly `set 3 remote=10.0.0.5`. `add` appends after the
// built-ins, so indices 0-3 keep meaning these four whatever else the device
// defines — and an index past them is a custom action whose identity the
// order alone does not give, which is where this stops.
var builtinLogOrder = []string{"memory", "disk", "echo", "remote"}

// positionalRef reads the numeric item reference out of `set 3 remote=...`.
// It requires the verb to be `set`: `add` takes no positional reference, and a
// number appearing anywhere else in the line is a value, not an identity.
func positionalRef(line string) (int, bool) {
	verb, rest, found := strings.Cut(strings.TrimSpace(line), " ")
	if !found || verb != "set" {
		return 0, false
	}
	tok, _, _ := strings.Cut(strings.TrimSpace(rest), " ")
	if tok == "" {
		return 0, false
	}
	n := 0
	for i := 0; i < len(tok); i++ {
		if tok[i] < '0' || tok[i] > '9' {
			return 0, false
		}
		n = n*10 + int(tok[i]-'0')
		if n > 9999 {
			return 0, false
		}
	}
	return n, true
}

// namedRef reads a bare-word item reference out of `set <name> prop=...`.
// A token carrying '=' is a property, and one starting with '[' is a find
// expression; neither is an identity.
func namedRef(line string) (string, bool) {
	verb, rest, found := strings.Cut(strings.TrimSpace(line), " ")
	if !found || verb != "set" {
		return "", false
	}
	tok, _, _ := strings.Cut(strings.TrimSpace(rest), " ")
	if tok == "" || strings.ContainsAny(tok, "=[]\"") {
		return "", false
	}
	return tok, true
}

// persists reports whether logs sent to this action outlive a reboot.
//
// `remote` needs its host checked, not just its name: RouterOS's built-in
// remote action defaults to `remote=0.0.0.0:514`, and an all-default action
// section is omitted from /export — so a rule reading `action=remote` on an
// otherwise untouched device ships logs precisely nowhere while looking like
// the fix. Same false-negative class as a custom action pointed at memory.
func (a logAction) persists() (yes, known bool) {
	switch a.target {
	case "memory", "echo":
		return false, true
	case "disk":
		return true, true
	case "remote":
		host := a.syslogHost()
		if host == "" {
			return false, true
		}
		ip, err := netip.ParseAddr(host)
		// A hostname is not something this can judge as unreachable, so it
		// counts: the finding is about a target that goes nowhere, not about
		// whether DNS resolves.
		return err != nil || !ip.IsUnspecified(), true
	}
	// RouterOS also defines email and script targets — `add name=mailer
	// target=email` was accepted by a 7.23.1 CHR — and may add more. An email
	// action ships critical events off-box, so answering "does not persist"
	// for it produced the sentence "every logging rule writes to memory or the
	// console" about a device that mails them out. What this knows about an
	// unrecognised target is nothing, and nothing is what it now says.
	return false, false
}

// syslogHost pulls the destination out of a `remote` value.
//
// Splitting on the first colon was wrong for the address family that uses
// colons: `remote=::ffff:10.0.0.5` was cut to an empty host and reported as
// persisting nothing, and the `host != "::"` guard beside it could never fire,
// because "::" had already become "". RouterOS was asked which forms it
// actually stores (7.23.1): `remote=2001:db8::1` is accepted and kept BARE
// with the port in its own `remote-port` property, while `remote=10.0.0.5:514`
// is also accepted and kept verbatim. So both shapes reach an export and the
// address has to be parsed, not scanned.
func (a logAction) syslogHost() string {
	s := strings.TrimSpace(a.remote)
	if s == "" {
		return ""
	}
	if ip, err := netip.ParseAddr(s); err == nil {
		return ip.String() // a bare address, v4 or v6
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		return host // host:port, or [v6]:port
	}
	return s // a bare hostname
}

func checkLoggingPersisted(c *Config) []Finding {
	body, ok := c.Section("/system logging")
	if !ok {
		// RouterOS omits a section that is entirely at defaults, and the
		// defaults are memory/echo — so an absent section IS the finding, not
		// a reason to stay quiet.
		return []Finding{{
			RuleID: "logging-not-persisted", Category: CatOperability, Severity: SevMedium,
			Section: "/system logging",
			Message: "logging is at its defaults, which write to memory only: the log is cleared on every reboot, so an unexpected restart erases the record of what caused it",
			Fix:     loggingFix,
		}}
	}
	targets, resolvable := logActionTargets(c)
	if !resolvable {
		// The action section modifies something this parser cannot identify,
		// so what the rules resolve to is not established. Silence beats a
		// verdict drawn from a partial read.
		return nil
	}
	for line := range strings.SplitSeq(body, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "add") && !strings.HasPrefix(line, "set") {
			continue
		}
		if propValue(line, "disabled") == "yes" {
			continue
		}
		action := propValue(line, "action")
		if action == "" {
			continue
		}
		resolved, known := targets[action]
		if !known {
			// An action this export does not define: it is custom and should
			// have been exported, so something is out of view. Saying nothing
			// is right — a rule that fires on what it could not establish is
			// how an audit teaches people to ignore it.
			return nil
		}
		persisted, known := resolved.persists()
		if !known {
			// An unrecognised target leaves the picture incomplete, the same
			// discipline logActionTargets applies to a line it cannot place.
			return nil
		}
		if persisted {
			return nil
		}
	}
	// Say what is actually true of THIS export. A rule reading `action=remote`
	// with no syslog host goes nowhere, but telling its operator that "every
	// logging rule writes to memory or the console" contradicts the line they
	// are looking at, and an audit that can be disproved at a glance stops
	// being read.
	msg := "every logging rule writes to memory or the console, and memory is cleared on reboot: an unexpected restart erases the record of what caused it"
	if why := whyNothingPersists(c, targets); why != "" {
		msg = why
	}
	return []Finding{{
		RuleID: "logging-not-persisted", Category: CatOperability, Severity: SevMedium,
		Section: "/system logging",
		Message: msg,
		Fix:     loggingFix,
	}}
}

// A rule's TOPIC LIST is deliberately not judged here. Three attempts tried to
// flag a rule as too narrow — any comma, then two positive topics, then three —
// and the rig disproved each in turn: `/log print` on a 7.24.2 CHR shows its
// most common message class carrying three topics at once
// (`system;info;account`, 23 of them), plus `script;error;debug` and
// `system;error;critical`. A rule reading `topics=system,info,account` persists
// every login on that device, and every version of the check called it
// "matches almost nothing".
//
// Whether a topic combination matches anything depends on the messages a device
// actually emits, which an offline export cannot show. The advice belongs in
// loggingFix, where it is offered as guidance; it is not a verdict this can
// establish.
//
// whyNothingPersists explains the SPECIFIC way this device fails to keep its
// logs, when the generic sentence would be visibly untrue.
//
// The catch-all reads "every logging rule writes to memory or the console",
// which is a false statement about a device whose rules read `action=remote` —
// the operator can see the word `remote` on screen while the tool denies it.
// An audit that can be disproved at a glance is one nobody finishes reading.
func whyNothingPersists(c *Config, targets map[string]logAction) string {
	// The caller has already returned when this section is absent, so it is
	// present here by construction.
	body, _ := c.Section("/system logging")
	var offBoxNoHost, anyEnabled bool
	for line := range strings.SplitSeq(body, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "add") && !strings.HasPrefix(line, "set") {
			continue
		}
		if propValue(line, "disabled") == "yes" {
			continue
		}
		anyEnabled = true
		resolved, known := targets[propValue(line, "action")]
		if !known {
			continue
		}
		if resolved.target == "remote" {
			// Mirror what persists() judges, which is empty OR unspecified.
			// Testing only for empty left the explicit `remote=0.0.0.0` case —
			// the built-in's own default, written out — falling through to the
			// generic sentence this function exists to avoid.
			if host := resolved.syslogHost(); host == "" {
				offBoxNoHost = true
			} else if ip, err := netip.ParseAddr(host); err == nil && ip.IsUnspecified() {
				offBoxNoHost = true
			}
		}

	}
	// Both can hold at once, and racing them discarded the accurate half. Say
	// each thing that was actually established, and nothing else.
	var why []string
	if offBoxNoHost {
		why = append(why, "a logging rule targets the remote action, but its syslog host is unset (RouterOS defaults it to 0.0.0.0), so those messages go nowhere")
	}
	if !anyEnabled {
		why = append(why, "every logging rule on this device is disabled, so nothing is written anywhere")
	}
	return strings.Join(why, "; and ")
}

// loggingFix names the topics worth persisting rather than saying "log to
// disk": logging everything to NAND wears the flash, which is why the default
// is memory in the first place. A rule matches a message carrying ALL its
// topics, so these are three rules and not one.
const loggingFix = "persist the low-volume topics that explain a failure, as separate rules " +
	"(a rule matches messages carrying every topic it lists, so `topics=critical,error,warning` matches almost nothing):\n" +
	"  /system logging add topics=critical action=disk\n" +
	"  /system logging add topics=error action=disk\n" +
	"  /system logging add topics=warning action=disk\n" +
	"Prefer action=remote to a syslog host where one exists: it costs the device's flash nothing and survives even a device that does not come back."

// checkClockSynchronised grades what the export establishes about the device's
// clock, in two steps, because one verdict cannot carry both cases honestly.
//
// Treating cloud time as equivalent to NTP was correct about the false
// positive it fixed — a router whose clock read the right time to the second
// was being told it had no time source — and wrong about everything else.
// `/ip cloud update-time` defaults to yes and RouterOS omits an all-default
// section from /export, so "neither source configured" describes only a device
// that went out of its way to write `update-time=no`. The rule could not fire
// on the CCR1036 whose 1970-stamped crash dumps are the reason it was written.
// A rule that cannot fire on its own motivating case is not a cautious rule,
// it is a dead one.
//
// So the cloud-time case gets its own finding at low severity. Relying on it is
// not a misconfiguration — it is the default, and on a device with internet it
// works — but it is a real fragility: it needs outbound reachability and DNS,
// and when it does not have them it fails silently and leaves the clock at the
// epoch. What the audit cannot see is whether THIS device has that
// connectivity, and the message says so instead of implying it knows.
// checkClockSynchronised fires only where the device has explicitly turned off
// both sources — a rare and unambiguous case, and the only one where "no time
// source is configured" is a statement of fact rather than an inference.
func checkClockSynchronised(c *Config) []Finding {
	if ntpEnabled(c) || cloudTimeEnabled(c) {
		return nil
	}
	return []Finding{{
		RuleID: "clock-not-synchronised", Category: CatOperability, Severity: SevMedium,
		Section: "/system ntp client",
		Message: "no time source is configured — the NTP client is disabled and the cloud time update is explicitly off: the clock starts from a fixed epoch at every boot, so log entries, crash dumps and file timestamps cannot be placed in time or correlated with anything else",
		Fix: "/system ntp client set enabled=yes servers=<host>[,<host>]\n" +
			"A device with no time source stamps its crash dumps 1970, which tells you nothing about when they happened.",
	}}
}

// checkNoExplicitTimeSource covers the case the rule above cannot reach, which
// is nearly every device: no NTP client, and no `/ip cloud` section to say what
// the other source is doing.
//
// It deliberately does NOT claim cloud time is enabled. That claim was written
// from the documented default of yes, and two CHRs disproved it: `/ip cloud
// print` reports `update-time: no` with "Cloud services not supported on CHR
// free licence", and `/ip cloud export` is empty — because no is the default
// THERE. So the section is omitted both when cloud time is on and when it is
// unavailable, and an offline export cannot tell those apart. Saying which one
// applies would be inventing a verdict.
//
// What is establishable is the part worth acting on: no time source is
// configured explicitly, so the clock depends on something this export does not
// show. Low severity, because that implicit source often works — MikroTik's
// cloud service on a device with internet, or the host's clock on a VM, which
// is why both lab CHRs read the correct time to the second while configuring no
// source at all.
func checkNoExplicitTimeSource(c *Config) []Finding {
	if ntpEnabled(c) || !cloudTimeEnabled(c) {
		return nil
	}
	return []Finding{{
		RuleID: "clock-no-explicit-source", Category: CatOperability, Severity: SevLow,
		Section: "/system ntp client",
		Message: "no NTP client is configured, so the clock depends on a source this export does not show: RouterOS omits `/ip cloud` at its platform default, and that default is update-time=yes on hardware but no on a CHR free licence, where cloud services are unavailable altogether — a device that turns out to have neither stamps its logs and crash dumps from the epoch, and nothing can be placed in time afterwards",
		Fix: "/system ntp client set enabled=yes servers=<host>[,<host>]\n" +
			"An explicit server settles it, and removes the dependency on reaching cloud.mikrotik.com — worth doing on any device that is management-only, behind a restrictive firewall, or otherwise not certain of its internet access. " +
			"A crash dump stamped 1970 is this finding, discovered after the fact.",
	}}
}

func ntpEnabled(c *Config) bool {
	body, ok := c.Section("/system ntp client")
	if !ok {
		return false // the client is disabled by default
	}
	return sectionHasProp(body, "enabled", "yes")
}

// cloudTimeEnabled reports whether the export leaves MikroTik's own clock sync
// possible. An ABSENT section reads as "not ruled out" rather than "on":
// RouterOS omits the section at its platform default, and that default is yes
// on hardware but no on a CHR free licence — verified on 7.23.1 and 7.24.2,
// where `/ip cloud print` says `update-time: no` and the export is still empty.
// Only an explicit update-time=no is a fact this function can return false for.
func cloudTimeEnabled(c *Config) bool {
	body, ok := c.Section("/ip cloud")
	if !ok {
		return true
	}
	return !sectionHasProp(body, "update-time", "no")
}

// sectionHasProp reports whether any line in a section sets key to value.
//
// It exists because the scan it replaces was the same substring-in-free-text
// trap that lineProps was written two functions above to eliminate: a comment
// reading "was enabled=yes, disabled pending fix" made `ntpEnabled` true and
// silenced a finding about a genuinely unanchored clock, and a comment
// mentioning update-time=no flipped the other clock rule the same way. A
// property value is operator free text; it cannot be scanned as structure.
func sectionHasProp(body, key, value string) bool {
	for line := range strings.SplitSeq(body, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "add") && !strings.HasPrefix(line, "set") {
			continue
		}
		if propValue(line, key) == value {
			return true
		}
	}
	return false
}

// lineProps parses an export line into its properties, honouring quotes.
//
// The naive version searched for `" key="` as a substring and took the first
// hit. Canonicalisation sorts properties alphabetically, so `comment` comes
// before `target` — and `add comment="use target=disk instead" target=memory`
// then read its target out of the comment, turning a memory-only action into
// a persisted one. Values are operator free text; they cannot be scanned as
// if they were structure.
func lineProps(line string) map[string]string {
	out := map[string]string{}
	for i := 0; i < len(line); {
		// Skip to the start of a token.
		for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		start := i
		for i < len(line) && line[i] != '=' && line[i] != ' ' && line[i] != '\t' {
			i++
		}
		if i >= len(line) || line[i] != '=' {
			// A bare word (the verb, or a positional ref): skip it.
			for i < len(line) && line[i] != ' ' && line[i] != '\t' {
				i++
			}
			continue
		}
		key := line[start:i]
		i++ // past '='
		var val string
		switch {
		case i < len(line) && line[i] == '"':
			i++
			var b strings.Builder
			for i < len(line) && line[i] != '"' {
				if line[i] == '\\' && i+1 < len(line) {
					i++
				}
				b.WriteByte(line[i])
				i++
			}
			i++ // past the closing quote
			val = b.String()
		case i < len(line) && line[i] == '[':
			// A find expression: keep it whole so callers can read inside it.
			depth := 0
			start := i
			for i < len(line) {
				if line[i] == '[' {
					depth++
				} else if line[i] == ']' {
					depth--
					if depth == 0 {
						i++
						break
					}
				}
				i++
			}
			val = line[start:i]
		default:
			start := i
			for i < len(line) && line[i] != ' ' && line[i] != '\t' {
				i++
			}
			val = line[start:i]
		}
		if key != "" {
			out[key] = val
		}
	}
	return out
}

// propValue pulls one `key=value` out of an export line.
func propValue(line, key string) string {
	return lineProps(line)[key]
}
