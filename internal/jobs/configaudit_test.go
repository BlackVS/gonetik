package jobs

import (
	"context"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/snapshot"
)

// TestConfigAuditJobNotifiesOnlyOnChange is the scheduled-audit agent: it runs
// the offline audit, records the summary, and notifies ONLY when the active
// findings change — a standing finding is recorded every run but never
// re-notified (nagging is how an audit teaches people to ignore it), and a
// resolved finding notifies once, clean.
func TestConfigAuditJobNotifiesOnlyOnChange(t *testing.T) {
	cap := &captureNotify{}
	e, st := testEngine(t, &fakeDialer{}, cap)
	ctx := context.Background()

	devID, err := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x", OSVersion: "7.23.1"})
	if err != nil {
		t.Fatal(err)
	}
	if err = st.UpdateDeviceFacts(ctx, devID, domain.Device{OSVersion: "7.23.1"}); err != nil {
		t.Fatal(err)
	}
	seed := func(body string) {
		t.Helper()
		var c snapshot.Canonicalizer
		canon := c.Canonicalize(body)
		if _, err := st.InsertSnapshot(ctx, domain.ConfigSnapshot{
			DeviceID: devID, SHA256: canon.Hash() + body[:1], OSVersion: "7.23.1", Reason: domain.ReasonManual,
		}, snapshot.Compress(body), snapshot.Compress(canon.Text())); err != nil {
			t.Fatal(err)
		}
	}
	runAudit := func() {
		t.Helper()
		if _, err := configAuditTask(ctx, e, domain.JobRun{DeviceID: devID, Kind: domain.JobConfigAudit}); err != nil {
			t.Fatal(err)
		}
	}

	// A config with a visible telnet finding.
	seed("/ip firewall filter\nadd action=drop chain=input\n/ip service\nset telnet disabled=no\n/ip ssh\nset strong-crypto=yes\n")

	// First audit: findings appear → one notification.
	runAudit()
	if len(cap.events) != 1 || cap.events[0].Type != "audit_findings" {
		t.Fatalf("first audit did not notify about new findings: %+v", cap.events)
	}
	if cap.events[0].Summary == "" {
		t.Fatal("notification carried no summary")
	}

	// Second audit, same config: the standing finding must NOT re-notify.
	runAudit()
	if len(cap.events) != 1 {
		t.Fatalf("a standing finding was re-notified (nagging): %+v", cap.events)
	}

	// Config fixed (telnet disabled, and nothing else trips): findings clear →
	// exactly one more notification, of type audit_clean.
	// Logging and a time source are both part of "clean" now: the scheduled
	// audit runs every category, and the operability rules flag a device that
	// logs only to memory (it erases the explanation of its own reboot) or that
	// has no time source but MikroTik's cloud (which needs internet and DNS, and
	// without them leaves every timestamp at the epoch).
	seed("/ip firewall filter\nadd action=drop chain=input\n/ip service\nset telnet disabled=yes\nset ftp disabled=yes\nset www disabled=yes\nset api disabled=yes\nset ssh address=10.0.0.0/8 disabled=no\nset reverse-proxy disabled=yes\n/ip ssh\nset strong-crypto=yes\n/system logging\nadd action=disk topics=critical\n/system ntp client\nset enabled=yes\n/system ntp client servers\nadd address=10.0.0.1\n")
	runAudit()
	if len(cap.events) != 2 || cap.events[1].Type != "audit_clean" {
		t.Fatalf("resolving the findings did not notify clean once: %+v", cap.events)
	}

	// Clean again: no further notification.
	runAudit()
	if len(cap.events) != 2 {
		t.Fatalf("a clean device kept notifying: %+v", cap.events)
	}
}

// TestAuditAcknowledgement is the declared-facts first consumer: a finding an
// operator has accepted (a declared audit-ack) moves out of the active set and
// no longer fails the audit, but is still reported — an accepted risk stays
// visible and revisitable.
func TestAuditAcknowledgement(t *testing.T) {
	e, st := testEngine(t, &fakeDialer{}, nil)
	ctx := context.Background()

	devID, err := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x", OSVersion: "7.23.1"})
	if err != nil {
		t.Fatal(err)
	}
	if err = st.UpdateDeviceFacts(ctx, devID, domain.Device{OSVersion: "7.23.1"}); err != nil {
		t.Fatal(err)
	}
	// telnet visibly enabled (insecure-service-enabled) on a 7.23 snapshot so
	// the reverse-proxy factory default (default-service-listening) also fires.
	body := "/ip firewall filter\nadd action=drop chain=input\n/ip service\nset telnet disabled=no\n/ip ssh\nset strong-crypto=yes\n"
	var c snapshot.Canonicalizer
	canon := c.Canonicalize(body)
	if _, err := st.InsertSnapshot(ctx, domain.ConfigSnapshot{
		DeviceID: devID, SHA256: canon.Hash(), OSVersion: "7.23.1", Reason: domain.ReasonManual,
	}, snapshot.Compress(body), snapshot.Compress(canon.Text())); err != nil {
		t.Fatal(err)
	}

	// Baseline: two rule ids fire, nothing acknowledged, not OK.
	rep, err := e.AuditDeviceConfig(ctx, devID)
	if err != nil {
		t.Fatal(err)
	}
	if rep.OK {
		t.Fatalf("expected findings, got OK: %+v", rep)
	}
	before := len(rep.Findings)
	if before < 2 {
		t.Fatalf("expected at least the telnet and reverse-proxy findings, got %d: %+v", before, rep.Findings)
	}

	// Accept the reverse-proxy default.
	if err := st.SetDeclaredFact(ctx, domain.DeclaredFact{
		Scope: domain.FactDevice, Subject: "r1", Kind: domain.KindAuditAck,
		Key: "default-service-listening", Reason: "used deliberately", DeclaredBy: "vvs",
	}); err != nil {
		t.Fatal(err)
	}

	rep, err = e.AuditDeviceConfig(ctx, devID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != before-1 {
		t.Fatalf("acknowledging one rule left %d active findings, want %d", len(rep.Findings), before-1)
	}
	if len(rep.Acknowledged) != 1 {
		t.Fatalf("acknowledged list has %d, want 1", len(rep.Acknowledged))
	}
	if rep.Acknowledged[0].Finding.RuleID != "default-service-listening" || rep.Acknowledged[0].Reason != "used deliberately" {
		t.Fatalf("acknowledged finding lost its identity/reason: %+v", rep.Acknowledged[0])
	}
	for _, f := range rep.Findings {
		if f.RuleID == "default-service-listening" {
			t.Fatal("the acknowledged rule is still in the active findings")
		}
	}

	// Accept every remaining active rule → OK, everything acknowledged. (The
	// telnet config also trips service-unrestricted, so there are three distinct
	// rule ids, not two — ack them all rather than assume the count.)
	acked := map[string]bool{"default-service-listening": true}
	for _, f := range rep.Findings {
		if acked[f.RuleID] {
			continue
		}
		acked[f.RuleID] = true
		if err := st.SetDeclaredFact(ctx, domain.DeclaredFact{
			Scope: domain.FactDevice, Subject: "r1", Kind: domain.KindAuditAck,
			Key: f.RuleID, Reason: "lab box", DeclaredBy: "vvs",
		}); err != nil {
			t.Fatal(err)
		}
	}
	rep, err = e.AuditDeviceConfig(ctx, devID)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.OK {
		t.Fatalf("every rule acknowledged but audit is not OK: %d active (%+v)", len(rep.Findings), rep.Findings)
	}
	if len(rep.Acknowledged) < before {
		t.Fatalf("expected all %d findings acknowledged, got %d", before, len(rep.Acknowledged))
	}
}
