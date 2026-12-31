package jobs

import (
	"context"
	"crypto/x509"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

type dohSession struct {
	fakeSession
	replies map[string]string
	closed  bool
}

func (s *dohSession) Close() error { s.closed = true; return nil }
func (s *dohSession) Run(ctx context.Context, cmd string) (string, error) {
	if v, ok := s.replies[cmd]; ok {
		return v, nil
	}
	return "", fmt.Errorf("private URL must never be echoed")
}

var unsupportedDoHURLs = []string{
	"https://user:private@dns.example.org/query",
	"https://dns.example.org/query#private",
	"https://dns.example.org/query?id=private/other",
	"https://-private.example.org/query",
	"https://private_.example.org/query",
	"https://Private.example.org/query",
	"https://private/query",
	"https://private.123/query",
	"https://private.0xabc/query",
	"https://192.0.2.1/private",
	"https://[2001:db8::1]/private",
	"https://dns.example.org:8443/private",
	"https://dns.example.org/a%2Fb?profile=private",
}

func TestDoHUnsupportedCurrentURL(t *testing.T) {
	ctx := t.Context()
	session := &dohSession{replies: map[string]string{}}
	for _, ep := range dohEndpoints {
		session.replies[`:if ([/ip dns get use-doh-server]="`+ep.url()+`") do={:put [:tostr [/ip dns get verify-doh-cert]]} else={:put "other"}`] = "other"
	}
	e, st := testEngine(t, &fakeDialer{session: session}, nil)
	id, err := st.CreateDevice(ctx, domain.Device{Name: "test", Address: "unused"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PinHostKey(ctx, id, "ssh-ed25519", "pin", "fp"); err != nil {
		t.Fatal(err)
	}
	for _, raw := range unsupportedDoHURLs {
		session.replies[dohStateCmd] = fmt.Sprintf("doh:true:%x", raw)
		chain, err := e.CheckDoHChain(ctx, id)
		if err != errCurrentURL || !strings.Contains(err.Error(), "current DoH URL") || chain.Host != "" {
			t.Fatal("chain check did not identify the current setting safely")
		}
		var report DoHReport
		rows := e.checkDoHEndpoint(ctx, id, &report, nil, nil)
		if len(rows) == 0 {
			t.Fatal("missing DNS diagnostics")
		}
		last := rows[len(rows)-1]
		if last.Label != "Router Fetch" || !last.Warning() || last.Detail != err.Error() || report.RepairPreview {
			t.Fatal("inconsistent DNS diagnostics")
		}
	}
}

func TestDoHLive(t *testing.T) {
	ctx := context.Background()
	session := &dohSession{replies: map[string]string{
		globalDoH: "32:false:0:0", globalProvider: "google", forwarderDoH: "3\r\n1:true\r\n2:false\r\n1:", builtinTrust: "default", defaultTrust: "fetch;dns", routerTime: fmt.Sprint(time.Now().Add(time.Hour).UnixNano()), logCA: "4", logTLS: "5", logBootstrap: "private",
	}}
	e, st := testEngine(t, &fakeDialer{session: session}, nil)
	dev := domain.Device{Name: "test", Address: "unused"}
	var err error
	dev.ID, err = st.CreateDevice(ctx, dev)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := e.CheckDoH(ctx, dev)
	if err != nil || !session.closed || len(rep.Settings) != 6 || !rep.Settings[5].Warning() {
		t.Fatal("incomplete diagnostics or session left open")
	}
	out := fmt.Sprint(rep)
	for _, v := range []string{"Google", "Disabled", "static DNS", "Includes DNS", "3 using DoH, 1 with verification off, 1 unknown", "Missing trusted CA 4", "Resolver lookup errors Unavailable"} {
		if !strings.Contains(out, v) {
			t.Error("missing", v)
		}
	}
	session.replies[globalDoH] = "0:false:2:0"
	session.replies[forwarderDoH] = "0"
	session.replies[builtinTrust] = "fetch;www"
	session.replies[routerTime] = fmt.Sprint(time.Now().UnixNano())
	rep, err = e.CheckDoH(ctx, dev)
	if err != nil || !strings.Contains(fmt.Sprint(rep.Settings), "Not configured") || strings.Contains(fmt.Sprint(rep.Settings), "Disabled") || !strings.Contains(fmt.Sprint(rep.Settings), "DNS not listed") || rep.Settings[len(rep.Settings)-1].Warning() {
		t.Error("inactive resolver or clock misclassified")
	}
	for _, flag := range []string{"true", "unknown"} {
		session.replies[globalDoH] = "10:" + flag + ":1:0"
		session.replies[globalProvider] = "private"
		delete(session.replies, builtinTrust)
		rep, err = e.CheckDoH(ctx, dev)
		if err != nil || strings.Contains(fmt.Sprint(rep), "private") || rep.Settings[1].Warning() != (flag == "unknown") {
			t.Error("bad optional reply handling")
		}
	}
	delete(session.replies, globalDoH)
	if _, err = e.CheckDoH(ctx, dev); err == nil || strings.Contains(err.Error(), "private") {
		t.Fatal("unredacted or missing refusal")
	}
	hold, release, err := e.claimDeviceForOp(ctx, dev.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	short, cancel := context.WithTimeout(ctx, 10*time.Millisecond)
	defer cancel()
	if _, err = e.CheckDoH(short, dev); err == nil || !strings.Contains(err.Error(), "busy") {
		t.Fatal("busy device not refused")
	}
	if _, err = e.CheckDoH(hold, dev); err == nil || strings.Contains(err.Error(), "busy") {
		t.Fatal("nested claim failed")
	}
}

func TestDoHInvalidResponses(t *testing.T) {
	s := &dohSession{replies: map[string]string{globalDoH: "1:true:1:0", builtinTrust: "private;dns", logCA: "-4", routerTime: "bad"}}
	rep, err := readDoH(context.Background(), s)
	if err != nil || !strings.Contains(fmt.Sprint(rep.Settings), "scope unavailable") || strings.Contains(fmt.Sprint(rep), "private") || rep.History[0].Detail != "Unavailable" {
		t.Fatal("ambiguous scope or malformed counts")
	}
	for _, raw := range []string{"bad", "-1:false:1:0", strings.Repeat("x", 4097)} {
		s.replies[globalDoH] = raw
		if _, err := readDoH(context.Background(), s); err == nil {
			t.Fatal("invalid response accepted")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = readDoH(ctx, s); err == nil {
		t.Fatal("interrupted read")
	}
}

func TestDoHForwarders(t *testing.T) {
	for _, raw := range []string{"", "private", "1", "65", "2\n1:false", "1\n-1:false", "1\n1:private"} {
		if detail, warn := dohForwarders(raw); !warn || strings.Contains(detail, "private") {
			t.Error("bad forwarder reply")
		}
	}
	for _, raw := range []string{"0", "1\n0:false", "1\n2:yes"} {
		if _, warn := dohForwarders(raw); warn {
			t.Error("unexpected warning")
		}
	}
}

func TestDoHRouterResolution(t *testing.T) {
	ctx := context.Background()
	s := &dohSession{replies: map[string]string{}}
	tg := dohTarget{Session: s}
	if !tg.resolverCheck(ctx).Warning() {
		t.Fatal("unreadable cache")
	}
	s.replies[`:put [:len [/ip dns cache find where name="example.org"]]`] = "1"
	s.replies[`:put [:len [/ip dns cache find where name="example.net"]]`] = "0"
	for _, value := range []string{"", "10.0.0.1", "not-an-address", "93.184.216.34"} {
		s.replies[`:put [:resolve domain-name="example.net" type=ipv4]`] = value
		row := tg.resolverCheck(ctx)
		if row.Warning() == (value == "93.184.216.34") || !strings.Contains(row.Detail, "example.net") {
			t.Fatal(row)
		}
	}
}

func TestDoHReportAdvice(t *testing.T) {
	var r DoHReport
	r.History = []DoHRow{{"Old log", "1", "Failed"}}
	r.Settings = []DoHRow{{"Router DNS", "answered", "Passed"}, {"Provider name", "private", "Skipped"}}
	if r.Status() != "Passed" {
		t.Fatal("history or intentional skip affected current result")
	}
	r.Settings = append(r.Settings, DoHRow{"Verify certificate", "Disabled", "Warning"})
	if r.Status() != "Warning" {
		t.Fatal("missing warning")
	}
	r.Settings = append(r.Settings, DoHRow{"Router Fetch", "missing CA", "Failed"})
	if r.Status() != "Failed" {
		t.Fatal("failed probe must outrank warning")
	}
	for _, tc := range []struct {
		chain          DoHChain
		enabled, trust bool
		fetch          error
		dns            DNSStatus
		repair         bool
	}{
		{DoHChain{Multiple: true, Candidate: "abc"}, false, true, errFetchCA, "Passed", true},
		{DoHChain{Multiple: true}, false, true, errFetchCA, "Passed", false},
		{DoHChain{Trust: dohMissing}, true, true, errFetchCA, "Passed", false},
		{DoHChain{Trust: dohMissing}, true, true, errFetchCA, "Warning", false},
		{DoHChain{Trust: dohMissing}, true, true, errFetchCA, "Failed", true},
		{DoHChain{Trust: dohReview}, false, false, errFetchCA, "Passed", false},
		{DoHChain{}, false, true, nil, "Passed", true},
		{DoHChain{}, false, false, nil, "Passed", false},
	} {
		var report DoHReport
		report.advise(tc.chain, tc.enabled, tc.trust, tc.fetch, tc.dns, dohRoots{})
		if report.RepairPreview != tc.repair || report.Advice == "" {
			t.Errorf("%+v: %+v", tc, report)
		}
	}
}

func TestDNSFreshAdvice(t *testing.T) {
	ctx := context.Background()
	s := &dohSession{replies: map[string]string{}}
	tg := dohTarget{Session: s}
	chain := DoHChain{Trust: dohMissing}
	for _, value := range []string{"", "1"} {
		for _, name := range []string{"example.org", "example.net", "example.com", "www.example.org"} {
			s.replies[`:put [:len [/ip dns cache find where name="`+name+`"]]`] = value
		}
		row := tg.resolverCheck(ctx)
		var r DoHReport
		r.advise(chain, true, false, errFetchCA, row.Status, dohRoots{})
		if row.Status != dnsWarning || r.RepairPreview || !strings.Contains(r.Advice, "Retry Check DNS later") || !strings.Contains(r.Advice, "uncached lookup") || strings.Contains(r.Advice, "Router DNS answered") {
			t.Fatal(row, r)
		}
	}
	var fresh DoHReport
	fresh.advise(chain, true, false, errFetchCA, dnsPassed, dohRoots{})
	if !strings.Contains(fresh.Advice, "Router DNS answered") || strings.Contains(fresh.Advice, "Retry Check DNS later") || fresh.RepairPreview {
		t.Fatal(fresh)
	}
	tg.Session = probeFixture{dohSession: s}
	var advice string
	for _, name := range []string{"internal.test", "bad.test"} {
		summary, rows := tg.probeNames(ctx, []string{name})
		r := DoHReport{Probes: rows}
		r.advise(chain, true, false, errFetchCA, summary.Status, dohRoots{})
		if r.RepairPreview || !strings.Contains(r.Advice, "Custom domains") || strings.Contains(r.Advice, name) || advice != "" && r.Advice != advice {
			t.Fatal(r)
		}
		advice = r.Advice
	}
}

func TestDNSPreviewRootLimit(t *testing.T) {
	for _, size := range []int{2450, 2451} {
		roots := dohRoots{single: &x509.Certificate{Raw: make([]byte, size)}}
		var r DoHReport
		r.advise(DoHChain{Trust: dohMissing}, true, false, errFetchCA, dnsFailed, roots)
		if r.RepairPreview != (size == 2450) || strings.Contains(r.Advice, "size limit") != (size == 2451) {
			t.Fatal(size, r)
		}
	}
}
