package configaudit

import (
	"slices"
	"strings"
	"testing"
)

// hardened is a config that trips no rules.
const hardened = `/ip firewall filter
add action=drop chain=input
/ip service
set api disabled=yes
set ftp disabled=yes
set ssh address=10.0.0.0/24 disabled=no
set telnet disabled=yes
set www disabled=yes
/ip ssh
set strong-crypto=yes
`

func findingIDs(fs []Finding) map[string]int {
	out := map[string]int{}
	for _, f := range fs {
		out[f.RuleID]++
	}
	return out
}

func TestHardenedConfigIsClean(t *testing.T) {
	if fs := Run(hardened, DefaultRules()); len(fs) != 0 {
		t.Fatalf("hardened config produced findings: %+v", fs)
	}
}

func TestRules(t *testing.T) {
	cases := []struct {
		name   string
		canon  string
		expect string // rule id that must fire
		count  int
	}{
		{
			name:   "insecure service enabled",
			canon:  hardened + "/ip service\nset telnet disabled=no\n",
			expect: "insecure-service-enabled",
			count:  1,
		},
		{
			name:   "unrestricted management service",
			canon:  strings.Replace(hardened, "set ssh address=10.0.0.0/24 disabled=no", "set ssh disabled=no", 1),
			expect: "service-unrestricted",
			count:  1,
		},
		{
			name:   "no firewall section",
			canon:  "/ip service\nset telnet disabled=yes\n/ip ssh\nset strong-crypto=yes\n",
			expect: "no-default-deny",
			count:  1,
		},
		{
			name:   "firewall without drop",
			canon:  strings.Replace(hardened, "add action=drop chain=input", "add action=accept chain=input", 1),
			expect: "no-default-deny",
			count:  1,
		},
		{
			name:   "default admin enabled",
			canon:  hardened + "/user\nadd group=full name=admin\n",
			expect: "default-admin-present",
			count:  1,
		},
		{
			name:   "snmp public community",
			canon:  hardened + "/snmp community\nset [ find default=yes ] name=public\n",
			expect: "snmp-default-community",
			count:  1,
		},
		{
			name:   "snmp write access",
			canon:  hardened + "/snmp community\nadd name=ops write-access=yes\n",
			expect: "snmp-default-community",
			count:  1,
		},
		{
			name:   "upnp enabled",
			canon:  hardened + "/ip upnp\nset enabled=yes\n",
			expect: "upnp-enabled",
			count:  1,
		},
		{
			name:   "mac server on all interfaces",
			canon:  hardened + "/tool mac-server\nset allowed-interface-list=all\n",
			expect: "mac-server-unrestricted",
			count:  1,
		},
		{
			name:   "bandwidth server enabled",
			canon:  hardened + "/tool bandwidth-server\nset enabled=yes\n",
			expect: "bandwidth-server-enabled",
			count:  1,
		},
		{
			name:   "neighbor discovery everywhere",
			canon:  hardened + "/ip neighbor discovery-settings\nset discover-interface-list=all\n",
			expect: "neighbor-discovery-all",
			count:  1,
		},
		{
			name:   "ssh weak crypto",
			canon:  strings.Replace(hardened, "set strong-crypto=yes", "set host-key-size=2048", 1),
			expect: "ssh-weak-crypto",
			count:  1,
		},
		{
			name: "forward-chain drop is not a management-plane default-deny",
			canon: strings.Replace(hardened, "add action=drop chain=input",
				"add action=drop chain=forward", 1),
			expect: "no-default-deny",
			count:  1,
		},
		{
			// A disabled rule enforces nothing, but reads like a default-deny
			// to a substring match — so the box scored clean with its
			// management plane wide open.
			name: "a disabled drop rule is not a default-deny",
			canon: strings.Replace(hardened, "add action=drop chain=input",
				"add action=drop chain=input disabled=yes", 1),
			expect: "no-default-deny",
			count:  1,
		},
		{
			// The rule searched the whole export, so this marker in a comment
			// anywhere satisfied it — while /ip ssh still ran default crypto.
			name: "strong-crypto in a comment does not harden ssh",
			canon: strings.Replace(hardened, "set strong-crypto=yes", "set host-key-size=2048", 1) +
				"/ip firewall filter\nadd action=accept chain=input comment=\"strong-crypto=yes\"\n",
			expect: "ssh-weak-crypto",
			count:  1,
		},
		{
			// Whole-body substring: a disabled community with write access
			// grants nothing, and must not be reported as if it did.
			name:   "a disabled snmp community with write access is not a finding",
			canon:  hardened + "/snmp community\nadd name=ops write-access=yes disabled=yes\n",
			expect: "snmp-default-community",
			count:  0,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ids := findingIDs(Run(tc.canon, DefaultRules()))
			if ids[tc.expect] != tc.count {
				t.Fatalf("rule %s fired %d time(s), want %d; all findings: %v", tc.expect, ids[tc.expect], tc.count, ids)
			}
		})
	}
}

// TestSslVariantsNotMistakenForInsecureServices is a regression test: the
// serviceLine pattern used \b, which matches at the "www"/"-" junction, so a
// router with ONLY the secure www-ssl/api-ssl services enabled was flagged
// as running insecure "www"/"api".
func TestSslVariantsNotMistakenForInsecureServices(t *testing.T) {
	canon := `/ip firewall filter
add action=drop chain=input
/ip service
set api-ssl address=10.0.0.0/24 disabled=no
set ftp disabled=yes
set telnet disabled=yes
set www-ssl address=10.0.0.0/24 disabled=no
/ip ssh
set strong-crypto=yes
`
	ids := findingIDs(Run(canon, DefaultRules()))
	if ids["insecure-service-enabled"] != 0 {
		t.Fatalf("www-ssl/api-ssl misidentified as insecure www/api: %v", ids)
	}
	if ids["service-unrestricted"] != 0 {
		t.Fatalf("address-restricted ssl services flagged unrestricted: %v", ids)
	}
}

// TestRejectCountsAsDefaultDeny: reject/tarpit are legitimate terminal deny
// actions and must satisfy the input-chain default-deny check.
func TestRejectCountsAsDefaultDeny(t *testing.T) {
	canon := strings.Replace(hardened, "add action=drop chain=input", "add action=reject chain=input", 1)
	if ids := findingIDs(Run(canon, DefaultRules())); ids["no-default-deny"] != 0 {
		t.Fatalf("reject-based input deny flagged as missing: %v", ids)
	}
}

// --- M8: the factory-defaults blind spot ---
//
// /export prints only non-default values, so a service left at a risky default
// never appears in the text at all — and a rule that can only read the export
// scores the router clean. These tests pin the fix that lets the audit reason
// about that silence, using the exact case a live fleet surfaced: reverse-proxy,
// added enabled by default in RouterOS 7.22.

// TestReverseProxyDefaultIsCaughtWhenInvisible is the M8 regression test. A
// router upgraded to 7.22+ that never touched /ip service has reverse-proxy
// listening on 443, unrestricted — and its /export says nothing. The audit must
// flag it from the version alone.
func TestReverseProxyDefaultIsCaughtWhenInvisible(t *testing.T) {
	// A clean, hardened config that does NOT mention reverse-proxy at all —
	// exactly what /export produces when the service is at its default.
	ids := findingIDs(RunOn(hardened, "7.23.1", DefaultRules()))
	if ids["default-service-listening"] != 1 {
		t.Fatalf("reverse-proxy default-on (invisible in /export) on 7.23.1 was not flagged: %v\n"+
			"this is the whole M8 blind spot: the service is on, listening on 443, and the export shows nothing", ids)
	}
	// Below 7.22 the service does not exist, so its absence from the export is
	// absence, not a default — the audit must not invent a finding.
	if ids := findingIDs(RunOn(hardened, "7.21.2", DefaultRules())); ids["default-service-listening"] != 0 {
		t.Fatalf("reverse-proxy flagged on 7.21.2, where it does not exist: %v", ids)
	}
	// With no version at all, the audit cannot place the default in time and
	// declines — same discipline as the legacy rules.
	if ids := findingIDs(Run(hardened, DefaultRules())); ids["default-service-listening"] != 0 {
		t.Fatalf("reverse-proxy flagged with no version to reason from: %v", ids)
	}
}

// TestReverseProxyDisabledIsClean: an operator who did disable it leaves a
// visible line, and the audit must trust that over the default.
func TestReverseProxyDisabledIsClean(t *testing.T) {
	canon := hardened + "/ip service\nset reverse-proxy disabled=yes\n"
	if ids := findingIDs(RunOn(canon, "7.23.1", DefaultRules())); ids["default-service-listening"] != 0 {
		t.Fatalf("reverse-proxy explicitly disabled was still flagged: %v", ids)
	}
}

// TestAddressRestrictedServiceIsNotFlagged is the fix for a real remediation: an
// operator who scopes reverse-proxy to their office/mesh ranges (rather than
// disabling it — it is used occasionally) has closed the exposure, and the
// audit must recognise that instead of nagging about an "enabled" service.
func TestAddressRestrictedServiceIsNotFlagged(t *testing.T) {
	// The exact fix applied on the fleet: address=10.0.0.0/8,192.168.0.0/24.
	canon := hardened + "/ip service\nset reverse-proxy address=10.0.0.0/8,192.168.0.0/24\n"
	if ids := findingIDs(RunOn(canon, "7.23.1", DefaultRules())); ids["default-service-listening"] != 0 {
		t.Fatalf("an address-restricted reverse-proxy was still flagged as an open default: %v", ids)
	}
	// But an enabled-and-unrestricted one still is (address="" is not a
	// restriction), so the fix does not blind the rule.
	open := hardened + "/ip service\nset reverse-proxy address=\"\"\n"
	if ids := findingIDs(RunOn(open, "7.23.1", DefaultRules())); ids["default-service-listening"] != 1 {
		t.Fatalf("an unrestricted reverse-proxy stopped being flagged: %v", ids)
	}
}

// TestInsecureServiceDefaultOnIsCaught: the same blind spot applies to the
// classic cleartext services. A versioned snapshot with no telnet line means
// telnet is at its default (enabled) — invisible in /export, but real.
func TestInsecureServiceDefaultOnIsCaught(t *testing.T) {
	// A config with a firewall and ssh hardening but that never mentions
	// telnet/ftp/www/api — so they stand at their enabled defaults.
	canon := "/ip firewall filter\nadd action=drop chain=input\n/ip ssh\nset strong-crypto=yes\n"
	ids := findingIDs(RunOn(canon, "7.23.1", DefaultRules()))
	// telnet, ftp, www, api — four insecure services, all default-on, none
	// disabled in the config.
	if ids["insecure-service-enabled"] != 4 {
		t.Fatalf("insecure services at their enabled default were not all flagged: %v (want 4)", ids)
	}
	// Without a version, the old behavior stands: only visibly-enabled services
	// flag, so a silent config produces none of these.
	if ids := findingIDs(Run(canon, DefaultRules())); ids["insecure-service-enabled"] != 0 {
		t.Fatalf("insecure-by-default fired without a version to justify it: %v", ids)
	}
}

// TestVisibleInsecureServiceStillCaughtWithoutVersion guards the pre-M8
// behavior: a config that visibly enables telnet is flagged whether or not a
// version is known — the defaults machinery must not have regressed the case
// that always worked.
func TestVisibleInsecureServiceStillCaughtWithoutVersion(t *testing.T) {
	canon := "/ip firewall filter\nadd action=drop chain=input\n/ip service\nset telnet disabled=no\n/ip ssh\nset strong-crypto=yes\n"
	if ids := findingIDs(Run(canon, DefaultRules())); ids["insecure-service-enabled"] != 1 {
		t.Fatalf("a visibly-enabled telnet was not flagged without a version: %v", ids)
	}
}

func TestAtLeast(t *testing.T) {
	for _, tc := range []struct {
		version  string
		maj, min int
		want     bool
	}{
		{"7.23.1", 7, 22, true},
		{"7.22.2", 7, 22, true},
		{"7.22", 7, 22, true},
		{"7.21.2", 7, 22, false},
		{"7.20.1 (stable)", 7, 22, false},
		{"8.1", 7, 22, true},
		{"6.49.10", 7, 22, false},
		{"7.23.1", 7, 0, true},
		{"", 7, 22, false}, // unknown: decline
		{"garbage", 7, 22, false},
	} {
		if got := (&Config{OSVersion: tc.version}).AtLeast(tc.maj, tc.min); got != tc.want {
			t.Errorf("(%q).AtLeast(%d,%d) = %v, want %v", tc.version, tc.maj, tc.min, got, tc.want)
		}
	}
}

// TestSeverityOrdering: findings come back most-severe first.
func TestSeverityOrdering(t *testing.T) {
	canon := strings.Replace(hardened, "set strong-crypto=yes", "set x=1", 1) + // low
		"/ip upnp\nset enabled=yes\n" + // medium
		"/ip service\nset telnet disabled=no\n" // high (+ medium unrestricted)
	fs := Run(canon, DefaultRules())
	if len(fs) < 3 {
		t.Fatalf("findings: %+v", fs)
	}
	last := 0
	for _, f := range fs {
		r := severityRank[f.Severity]
		if r < last {
			t.Fatalf("findings not sorted by severity: %+v", fs)
		}
		last = r
	}
	if fs[0].Severity != SevHigh {
		t.Fatalf("first finding not high: %+v", fs[0])
	}
}

// Every rule has to be presentable, because the rule set IS the project's
// best-practices list — `gonetik audit rules` generates it rather than a prose
// document kept beside the code, which would drift the moment a rule changed.
// A rule with no description cannot appear in that list usefully, and a
// duplicate id cannot be acknowledged or waived.
func TestEveryRuleIsPresentableAsGuidance(t *testing.T) {
	seen := map[string]bool{}
	byCategory := map[Category]int{}
	for _, r := range AllRules() {
		if r.ID == "" {
			t.Errorf("a rule has no id: %+v", r)
			continue
		}
		if seen[r.ID] {
			t.Errorf("%s: duplicate rule id — a finding nobody can uniquely acknowledge", r.ID)
		}
		seen[r.ID] = true

		if r.Description == "" {
			t.Errorf("%s: no description — it cannot be listed as guidance, only as a name", r.ID)
		}
		switch r.Severity {
		case SevHigh, SevMedium, SevLow:
		default:
			t.Errorf("%s: severity %q is not high, medium or low", r.ID, r.Severity)
		}
		if slices.Contains(Categories(), r.Category) {
			byCategory[r.Category]++
		} else {
			t.Errorf("%s: category %q is one no `audit` subcommand selects", r.ID, r.Category)
		}
		if r.Check == nil {
			t.Errorf("%s: no check — guidance nothing verifies is a paragraph, which is what this list exists to avoid", r.ID)
		}
	}
	// Each category must actually have rules: an empty one would print a
	// heading and nothing, reading as "nothing to do here".
	for _, c := range Categories() {
		if byCategory[c] == 0 {
			t.Errorf("category %q has no rules", c)
		}
	}
}

func TestPrereleaseDefaultServiceAssessment(t *testing.T) {
	body := "/ip service\nset telnet disabled=yes\nset ftp disabled=yes\nset www disabled=yes\nset api disabled=yes\nset ssh disabled=yes\n/ip ssh\nset strong-crypto=yes\n/ip firewall filter\nadd chain=input action=drop\n"
	for _, version := range []string{"7.25beta3", "7.25rc2", "7.25beta3 (testing)"} {
		findings := RunOnDevice(body, version, "", RulesFor(CatSecurity))
		found := false
		for _, f := range findings {
			if f.RuleID == "default-service-listening" && strings.Contains(f.Message, "reverse-proxy") {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s skipped reverse-proxy default: %+v", version, findings)
		}
	}
	for _, version := range []string{"7.25beta!", "7.25wat3", "7.25.", "7.25 extra"} {
		if _, err := ParseVersion(version); err == nil {
			t.Fatalf("accepted invalid evidence %q", version)
		}
	}
}

func TestServiceRestrictionPropertyNames(t *testing.T) {
	for _, tc := range []struct {
		name, properties     string
		restricted, disabled bool
	}{
		{"legacy", "address=192.0.2.0/24", true, false},
		{"current", "available-from=192.0.2.0/24", true, false},
		{"quoted list", `available-from="192.0.2.0/24,2001:db8::/32"`, true, false},
		{"legacy empty", `address=""`, false, false},
		{"current empty", `available-from=""`, false, false},
		{"absent", "port=22", false, false},
		{"comment only", `comment="address=192.0.2.0/24 available-from=192.0.2.0/24"`, false, false},
		{"disabled", "disabled=yes", false, true},
		{"disabled in comment", `comment="disabled=yes"`, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, svc := range []string{"ssh", "winbox", "reverse-proxy"} {
				canon := "/ip service\nset " + svc + " " + tc.properties + "\n"
				findings := RunOn(canon, "7.25.2", DefaultRules())
				rule := "service-unrestricted"
				if svc == "reverse-proxy" {
					rule = "default-service-listening"
				}
				found := false
				for _, f := range findings {
					if f.RuleID == rule && strings.Contains(f.Message, `service "`+svc+`"`) {
						found = true
					}
				}
				want := !tc.restricted && !tc.disabled
				if found != want {
					t.Errorf("%s: unrestricted finding=%v, want %v; findings=%+v", svc, found, want, findings)
				}
			}
		})
	}
}
