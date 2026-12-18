// Package configaudit is a rule-based security check over a device's
// canonical config export. It is fully offline — rules read the stored
// snapshot, never the device — and table-driven so new checks are one entry
// in DefaultRules.
//
// A structural caveat inherited from RouterOS: /export prints non-default
// values only, so a setting left at a risky default may not appear in the
// text at all. Rules therefore flag what is visible (explicitly enabled
// services, missing hardening markers) and say so in their messages.
package configaudit

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/BlackVS/gonetik/internal/rosver"
	"github.com/BlackVS/gonetik/internal/snapshot"
)

// Severity ranks a finding.
type Severity string

const (
	SevHigh   Severity = "high"
	SevMedium Severity = "medium"
	SevLow    Severity = "low"
)

// Category groups rules by the question they answer. Security asks "is this
// device exposed?"; Legacy asks "is this config a fossil of how it got here?"
// — valid, accepted by RouterOS, and quietly not what anyone would write today
// (see legacy.go).
type Category string

const (
	CatSecurity    Category = "security"
	CatLegacy      Category = "legacy"
	CatOperability Category = "operability"
)

// Categories is every category, in the order a listing should present them
// (worst question first).
//
// It is the source the CODE derives from — ParseCategory, the CLI's listing
// and its subcommand table, the invariant tests. It is deliberately not a
// claim that a new category appears everywhere on its own: the prose that
// tells humans and LLMs what to pass (the API's 400 body, the MCP tool
// description and its jsonschema tag) is written text, and CategoryChoices
// exists so at least the machine-readable half of that can be generated.
func Categories() []Category { return []Category{CatSecurity, CatLegacy, CatOperability} }

// CategoryChoices renders what a category argument accepts, for help text and
// error messages: "security, legacy, operability, or all".
func CategoryChoices() string {
	names := make([]string, 0, len(Categories())+1)
	for _, c := range Categories() {
		names = append(names, string(c))
	}
	names = append(names, "all")
	return strings.Join(names[:len(names)-1], ", ") + ", or " + names[len(names)-1]
}

// SortRules orders rules the way findings are ordered — most severe first,
// then by id — so a listing of the rules and a report of what they found
// cannot disagree about which checks matter most.
func SortRules(rules []Rule) {
	sort.SliceStable(rules, func(i, j int) bool {
		if severityRank[rules[i].Severity] != severityRank[rules[j].Severity] {
			return severityRank[rules[i].Severity] < severityRank[rules[j].Severity]
		}
		return rules[i].ID < rules[j].ID
	})
}

// severityRank orders findings most-severe first.
var severityRank = map[Severity]int{SevHigh: 0, SevMedium: 1, SevLow: 2}

// Finding is one rule hit.
type Finding struct {
	RuleID   string   `json:"rule_id"`
	Category Category `json:"category"`
	Severity Severity `json:"severity"`
	Section  string   `json:"section,omitempty"`
	Message  string   `json:"message"`
	// Fix, when set, says what the config should look like instead. Legacy
	// findings carry it; a finding that only says "this is wrong" leaves the
	// operator exactly where they started.
	Fix string `json:"fix,omitempty"`
}

// Config is a parsed canonical export, handed to rule checks.
type Config struct {
	Canon    string
	Sections map[string]string
	// OSVersion is the device's RouterOS version ("7.23.1"), or "" when it is
	// not known. Legacy rules need it: a `/routing ospf network` statement is
	// a *fossil* on v7 and *correct* on v6, and a rule that cannot tell the
	// difference would nag every v6 device about being a v6 device.
	OSVersion string
	// Board is the device's model ("CRS326-24G-2S+", "RB2011UiAS"), or "" when
	// unknown. Some config is legacy on one board and the *recommended* model on
	// another — the switch-chip VLAN table is a fossil on a CRS3xx and the only
	// hardware-offloaded option on a multi-chip RB2011 — so a rule that judges
	// it without knowing the board is guessing.
	Board string
}

// Section returns a section's body and whether it exists.
func (c *Config) Section(path string) (string, bool) {
	body, ok := c.Sections[path]
	return body, ok
}

// MajorVersion is the leading number of OSVersion, or 0 when unknown.
func (c *Config) MajorVersion() int {
	// Preserve bare-major legacy input; completeness still requires a full version.
	if n, err := strconv.Atoi(c.OSVersion); err == nil {
		return n
	}
	v, err := ParseVersion(c.OSVersion)
	if err != nil {
		return 0
	}
	return v.Major
}

// ParseVersion defines the version evidence that the audit can assess.
// Keep rule comparisons and completeness on the same supported syntax.
func ParseVersion(raw string) (rosver.Version, error) {
	if !auditVersionSyntax.MatchString(strings.TrimSpace(raw)) {
		return rosver.Version{}, fmt.Errorf("unsupported audit version")
	}
	v, err := rosver.Parse(raw)
	if err != nil {
		return rosver.Version{}, err
	}
	if v.Major == 0 {
		return rosver.Version{}, fmt.Errorf("unknown audit version")
	}
	return v, nil
}

var auditVersionSyntax = regexp.MustCompile(`^[0-9]+\.[0-9]+(?:\.[0-9]+)?(?:(?:beta|rc)[0-9]+)?(?: \((?:stable|long-term|testing|development)\))?$`)

func (c *Config) versionParts() (major, minor int) {
	v, err := ParseVersion(c.OSVersion)
	if err != nil {
		return 0, 0
	}
	return v.Major, v.Minor
}

// AtLeast reports whether the device's RouterOS version is at least
// major.minor. It is FALSE when the version is unknown — the audit declines to
// reason about a default it cannot place in time, the same discipline the
// legacy rules use. So a caller gets "yes this version has the feature", never
// "probably".
func (c *Config) AtLeast(major, minor int) bool {
	if c.OSVersion == "" {
		return false
	}
	maj, min := c.versionParts()
	if maj == 0 {
		return false
	}
	return maj > major || (maj == major && min >= minor)
}

// Rule is one check.
type Rule struct {
	ID          string
	Category    Category
	Severity    Severity
	Description string
	Check       func(c *Config) []Finding
}

// Run evaluates rules over a canonical export with no version context. Legacy
// rules need the version (see RunOn); this is the security-audit entry point.
func Run(canon string, rules []Rule) []Finding {
	return RunOn(canon, "", rules)
}

// AllRules is every built-in rule, in every category.
func AllRules() []Rule {
	return append(append(DefaultRules(), LegacyRules()...), OperabilityRules()...)
}

// RulesFor returns the built-in rules in the named categories; no categories
// means all of them. An unknown category simply selects nothing, so a typo
// audits nothing rather than silently auditing everything.
func RulesFor(cats ...Category) []Rule {
	if len(cats) == 0 {
		return AllRules()
	}
	want := map[Category]bool{}
	for _, c := range cats {
		want[c] = true
	}
	var out []Rule
	for _, r := range AllRules() {
		// No empty-category fallback: every rule declares its category and the
		// invariant test enforces it, so a default here would be a second,
		// silent answer to a question that already has one — and it would file
		// a mis-declared legacy rule under `audit config`.
		if want[r.Category] {
			out = append(out, r)
		}
	}
	return out
}

// IncludesLegacy reports whether a category selection covers the legacy rules
// (an empty selection means every category, so it does).
func IncludesLegacy(cats ...Category) bool {
	if len(cats) == 0 {
		return true
	}
	for _, c := range cats {
		if c == CatLegacy {
			return true
		}
	}
	return false
}

// IncludesSecurity reports whether the selected audit covers security rules.
func IncludesSecurity(cats ...Category) bool {
	return len(cats) == 0 || slices.Contains(cats, CatSecurity)
}

// ParseCategory maps a user-supplied category name ("security", "legacy",
// "all"/"") onto a selection for RulesFor. ok=false means the name is not one
// we have — the caller should refuse rather than quietly audit the wrong thing.
func ParseCategory(s string) (cats []Category, ok bool) {
	want := Category(strings.ToLower(strings.TrimSpace(s)))
	if want == "" || want == "all" {
		return nil, true
	}
	if slices.Contains(Categories(), want) {
		return []Category{want}, true
	}
	return nil, false
}

// RunOn evaluates rules over a canonical export from a device running
// osVersion, returning findings sorted by severity then rule id.
func RunOn(canon, osVersion string, rules []Rule) []Finding {
	return RunOnDevice(canon, osVersion, "", rules)
}

// RunOnDevice is RunOn with the device's board as well: the rules that judge
// switching config cannot tell a fossil from the recommended model without it.
func RunOnDevice(canon, osVersion, board string, rules []Rule) []Finding {
	cfg := &Config{Canon: canon, Sections: snapshot.Sections(canon), OSVersion: osVersion, Board: board}
	var out []Finding
	for _, r := range rules {
		for _, f := range r.Check(cfg) {
			if f.RuleID == "" {
				f.RuleID = r.ID
			}
			if f.Severity == "" {
				f.Severity = r.Severity
			}
			if f.Category == "" {
				f.Category = r.Category
			}
			out = append(out, f)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if severityRank[out[i].Severity] != severityRank[out[j].Severity] {
			return severityRank[out[i].Severity] < severityRank[out[j].Severity]
		}
		return out[i].RuleID < out[j].RuleID
	})
	return out
}

// managementServices are every /ip service that should be address-restricted.
var managementServices = []string{"telnet", "ftp", "www", "www-ssl", "api", "api-ssl", "ssh", "winbox"}

// serviceDefault records the factory-default state of one /ip service entry.
//
// This is the answer to the audit's oldest blind spot: /export prints only
// non-default values, so a service the config never mentions is running at
// exactly these defaults — and a rule that can only read the export text sees
// nothing and calls the router clean. This table is how the audit reasons about
// that silence. It is the seed of the version-keyed defaults table the roadmap
// (A1) generalises; today it carries only entries verified against MikroTik's
// documentation AND a live fleet, because a default guessed from plausibility
// is exactly the mistake that shipped four dead OSPF rules.
type serviceDefault struct {
	name string
	// sinceMajor/sinceMinor: the service exists, at this default, from this
	// version. 0/0 means "every version in scope". reverse-proxy is 7.22.
	sinceMajor, sinceMinor int
	enabledByDefault       bool
	// insecure marks cleartext or otherwise high-risk services (the classic
	// telnet/ftp/www/api). Non-insecure entries are still unexpected listeners.
	insecure bool
	note     string // why it matters, appended to the finding
}

var serviceDefaults = []serviceDefault{
	// telnet/ftp/www/api are enabled by default on every RouterOS in scope:
	// MikroTik's own First Time Configuration guide lists
	// "/ip service disable telnet,ftp,www,api" as a hardening step, which is
	// only meaningful because they ship enabled. Cleartext or high-risk.
	{name: "telnet", enabledByDefault: true, insecure: true},
	{name: "ftp", enabledByDefault: true, insecure: true},
	{name: "www", enabledByDefault: true, insecure: true},
	{name: "api", enabledByDefault: true, insecure: true},
	// reverse-proxy was ADDED in 7.22 already enabled — TCP/443, no address
	// restriction, certificate=none — and most operators do not know it exists.
	// Verified on a live fleet (2026-07-13): absent below 7.22, present and
	// enabled at and above it, uniform across independently-configured routers
	// (a default, not a choice), with live public sessions on a WAN-exposed
	// box. This is the blind spot in the flesh: nobody turned it on, and
	// /export shows nothing.
	{name: "reverse-proxy", sinceMajor: 7, sinceMinor: 22, enabledByDefault: true,
		note: "added enabled by default in RouterOS 7.22 on TCP/443 with no address restriction; it shares 443 with www-ssl and most operators never enabled it"},
}

// serviceAddressRestricted accepts both spellings of the service source list.
// RouterOS 7.25.2 exports use available-from; older exports use address.
// An absent or empty property is not a restriction.
func serviceAddressRestricted(c *Config, name string) bool {
	line, ok := serviceLine(c, name)
	if !ok {
		return false
	}
	props := lineProps(line)
	return strings.TrimSpace(props["address"]) != "" || strings.TrimSpace(props["available-from"]) != ""
}

// serviceState reports whether a service is enabled, seeing through the defaults
// /export omits. byDefault distinguishes a config that visibly enables it from
// one that merely never disabled it. decided=false means the answer needs the
// version and the config does not supply enough to tell — the audit declines
// rather than guess.
func serviceState(c *Config, d serviceDefault) (enabled, byDefault, decided bool) {
	if line, ok := serviceLine(c, d.name); ok {
		// The export mentions it: trust the visible state.
		return propValue(line, "disabled") != "yes", false, true
	}
	// Silent in the export means the service is at its default — but only say so
	// on a version where that default applies. Below the service's since-version
	// (or with no version at all) we cannot tell absence-because-default from
	// absence-because-feature-does-not-exist, so we decline.
	if !c.AtLeast(d.sinceMajor, d.sinceMinor) {
		return false, false, false
	}
	return d.enabledByDefault, true, true
}

// serviceLine finds the "set <name> ..." line for a service in /ip service.
// The name must be followed by whitespace or end-of-line — a \b boundary
// would also match at "www-ssl"/"api-ssl" ('-' is a non-word character),
// flagging the secure variants under the insecure names.
func serviceLine(c *Config, name string) (string, bool) {
	body, ok := c.Section("/ip service")
	if !ok {
		return "", false
	}
	re := regexp.MustCompile(`(?m)^set ` + regexp.QuoteMeta(name) + `(?:\s.*)?$`)
	line := re.FindString(body)
	return line, line != ""
}

// denyActionRE matches the RouterOS actions that terminate unsolicited
// traffic; reject and tarpit are legitimate default-deny choices too.
var denyActionRE = regexp.MustCompile(`\baction=(drop|reject|tarpit)\b`)

// DefaultRules is the built-in check set.
func DefaultRules() []Rule {
	return []Rule{
		{
			ID: "doh-verification-disabled", Category: CatSecurity, Severity: SevMedium,
			Description: "Verify the DNS over HTTPS (DoH) server certificate for the global resolver and enabled forwarders.",
			Check:       checkDoHDisabled,
		},
		{
			ID: "doh-verification-unknown", Category: CatSecurity, Severity: SevLow,
			Description: "Confirm DoH certificate verification when the export does not establish its state.",
			Check:       checkDoHUnknown,
		},
		{
			ID: "insecure-service-enabled", Category: CatSecurity, Severity: SevHigh,
			Description: "cleartext/high-risk management services (telnet, ftp, www, api) must be disabled",
			Check: func(c *Config) []Finding {
				var out []Finding
				for _, d := range serviceDefaults {
					if !d.insecure {
						continue
					}
					enabled, byDefault, decided := serviceState(c, d)
					if !decided || !enabled {
						continue
					}
					msg := fmt.Sprintf("insecure service %q is enabled", d.name)
					if byDefault {
						// The whole point of M8: this is on because nobody turned
						// it off, and /export never showed it.
						msg += " at its factory default — /export does not print defaults, so it is invisible there; confirm with `/ip service print`"
					}
					out = append(out, Finding{Section: "/ip service", Message: msg})
				}
				return out
			},
		},
		{
			ID: "default-service-listening", Category: CatSecurity, Severity: SevMedium,
			Description: "network services left enabled at their factory default (invisible in /export) — notably reverse-proxy, added enabled in 7.22",
			Check: func(c *Config) []Finding {
				var out []Finding
				for _, d := range serviceDefaults {
					if d.insecure {
						continue // covered, with HIGH severity, above
					}
					enabled, byDefault, decided := serviceState(c, d)
					if !decided || !enabled {
						continue
					}
					// An operator who set an address= restriction has scoped the
					// listener on purpose — it is no longer an unexpected open
					// default. (Restricting reverse-proxy to office/mesh ranges
					// is exactly the right fix, and the audit must recognise it
					// rather than keep nagging.)
					if serviceAddressRestricted(c, d.name) {
						continue
					}
					msg := fmt.Sprintf("service %q is enabled", d.name)
					if d.note != "" {
						msg += " — " + d.note
					}
					if byDefault {
						msg += " (at its factory default; not shown in /export — confirm with `/ip service print` and disable or address-restrict it if unused)"
					}
					out = append(out, Finding{Section: "/ip service", Message: msg})
				}
				return out
			},
		},
		{
			ID: "service-unrestricted", Category: CatSecurity, Severity: SevMedium,
			Description: "enabled management services should be restricted to management addresses",
			Check: func(c *Config) []Finding {
				var out []Finding
				for _, svc := range managementServices {
					line, ok := serviceLine(c, svc)
					if !ok || propValue(line, "disabled") == "yes" {
						continue
					}
					if !serviceAddressRestricted(c, svc) {
						out = append(out, Finding{Section: "/ip service",
							Message: fmt.Sprintf("service %q accepts connections from any address (no address= or available-from= restriction)", svc)})
					}
				}
				return out
			},
		},
		{
			ID: "no-default-deny", Category: CatSecurity, Severity: SevHigh,
			Description: "the firewall filter's input chain must terminate unsolicited traffic (drop/reject/tarpit)",
			Check: func(c *Config) []Finding {
				body, ok := c.Section("/ip firewall filter")
				if !ok {
					return []Finding{{Message: "no /ip firewall filter section — device may be unprotected"}}
				}
				// A deny rule anywhere is not enough: a forward-chain drop
				// says nothing about the management plane. Require one in the
				// input chain specifically — and an *enabled* one, since a
				// rule carrying disabled=yes enforces nothing at all while
				// still reading like a default-deny to a substring match.
				for _, line := range strings.Split(body, "\n") {
					if strings.Contains(line, "chain=input") && denyActionRE.MatchString(line) &&
						!strings.Contains(line, "disabled=yes") {
						return nil
					}
				}
				return []Finding{{Section: "/ip firewall filter",
					Message: "input chain has no drop/reject rule — no default-deny on the management plane"}}
			},
		},
		{
			ID: "default-admin-present", Category: CatSecurity, Severity: SevMedium,
			Description: "the well-known default admin account should be replaced with a named account",
			Check: func(c *Config) []Finding {
				body, ok := c.Section("/user")
				if !ok {
					return nil
				}
				re := regexp.MustCompile(`(?m)^(add|set).*\bname=admin\b.*$`)
				if line := re.FindString(body); line != "" && !strings.Contains(line, "disabled=yes") {
					return []Finding{{Section: "/user",
						Message: "default account \"admin\" is present and enabled — create a named admin and disable it"}}
				}
				return nil
			},
		},
		{
			ID: "snmp-default-community", Category: CatSecurity, Severity: SevHigh,
			Description: "SNMP must not use the default \"public\" community, and never with write access",
			Check: func(c *Config) []Finding {
				var out []Finding
				if body, ok := c.Section("/snmp community"); ok {
					re := regexp.MustCompile(`(?m)^.*\bname=public\b.*$`)
					if line := re.FindString(body); line != "" && !strings.Contains(line, "disabled=yes") {
						out = append(out, Finding{Section: "/snmp community",
							Message: "SNMP community \"public\" is configured — use a unique community name"})
					}
					// Per line, not per section: a whole-body substring flagged
					// a community that is disabled (and grants nothing) just
					// because some *other* line in the section had write access.
					for _, line := range strings.Split(body, "\n") {
						if strings.Contains(line, "write-access=yes") && !strings.Contains(line, "disabled=yes") {
							out = append(out, Finding{Section: "/snmp community",
								Message: "an SNMP community has write access"})
							break
						}
					}
				}
				return out
			},
		},
		{
			ID: "upnp-enabled", Category: CatSecurity, Severity: SevMedium,
			Description: "UPnP lets LAN hosts open WAN ports on their own",
			Check: func(c *Config) []Finding {
				if body, ok := c.Section("/ip upnp"); ok && strings.Contains(body, "enabled=yes") {
					return []Finding{{Section: "/ip upnp", Message: "UPnP is enabled"}}
				}
				return nil
			},
		},
		{
			ID: "mac-server-unrestricted", Category: CatSecurity, Severity: SevMedium,
			Description: "MAC telnet/winbox should be limited to a management interface list",
			Check: func(c *Config) []Finding {
				var out []Finding
				for _, sec := range []string{"/tool mac-server", "/tool mac-server mac-winbox"} {
					if body, ok := c.Section(sec); ok &&
						(strings.Contains(body, "allowed-interface-list=all") ||
							strings.Contains(body, "interface-list=all")) {
						out = append(out, Finding{Section: sec,
							Message: sec + " is reachable on all interfaces"})
					}
				}
				return out
			},
		},
		{
			ID: "bandwidth-server-enabled", Category: CatSecurity, Severity: SevLow,
			Description: "the bandwidth-test server is a DoS/reflection vector",
			Check: func(c *Config) []Finding {
				if body, ok := c.Section("/tool bandwidth-server"); ok && strings.Contains(body, "enabled=yes") {
					return []Finding{{Section: "/tool bandwidth-server", Message: "bandwidth-test server is enabled"}}
				}
				return nil
			},
		},
		{
			ID: "neighbor-discovery-all", Category: CatSecurity, Severity: SevLow,
			Description: "neighbor discovery should not announce the device on all interfaces",
			Check: func(c *Config) []Finding {
				if body, ok := c.Section("/ip neighbor discovery-settings"); ok &&
					strings.Contains(body, "discover-interface-list=all") {
					return []Finding{{Section: "/ip neighbor discovery-settings",
						Message: "neighbor discovery announces on all interfaces"}}
				}
				return nil
			},
		},
		{
			ID: "ssh-weak-crypto", Category: CatSecurity, Severity: SevLow,
			Description: "SSH strong-crypto hardening is recommended",
			Check: func(c *Config) []Finding {
				// Look in /ip ssh, not the whole export: searching every line
				// meant any occurrence of the marker anywhere — a firewall
				// rule's comment="strong-crypto=yes" — silently satisfied the
				// rule. /export prints non-defaults only, so an absent section
				// (or an absent setting within it) means the default (off).
				body, ok := c.Section("/ip ssh")
				if ok && strings.Contains(body, "strong-crypto=yes") {
					return nil
				}
				return []Finding{{Section: "/ip ssh",
					Message: "ssh strong-crypto is not enabled (hardening recommendation)"}}
			},
		},
	}
}
