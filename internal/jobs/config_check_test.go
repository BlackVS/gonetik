package jobs

import (
	"context"
	"encoding/json"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/snapshot"
	"strings"
	"testing"
	"time"
)

func TestConfigCheckPersistsFullEvidenceAndInvalidates(t *testing.T) {
	e, s := testEngine(t, &fakeDialer{}, nil)
	ctx := context.Background()
	id, err := s.CreateDevice(ctx, domain.Device{Name: "config-check", Address: "unused", OSVersion: "7.24.2"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = e.RecordConfigCheck(ctx, id); err == nil {
		t.Fatal("missing snapshot must remain unavailable")
	}
	counts, _ := s.ConfigCheckCounts(ctx, time.Now())
	if counts["unavailable"] != 1 {
		t.Fatal(counts)
	}
	if err = s.UpdateDeviceFacts(ctx, id, domain.Device{OSVersion: "7.24.2"}); err != nil {
		t.Fatal(err)
	}
	body := "/ip service\nset telnet disabled=no\n"
	sid, err := s.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: id, SHA256: "one", OSVersion: "7.24.2", Reason: domain.ReasonManual}, snapshot.Compress(body), snapshot.Compress(body))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := e.RecordConfigCheck(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	saved, err := s.ConfigCheck(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	var decoded ConfigAuditReport
	if err = json.Unmarshal(saved.Report, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.SnapshotID != sid || len(decoded.Findings) != len(rep.Findings) || !saved.Complete {
		t.Fatalf("incomplete saved result: %+v", saved)
	}
	expiry := time.Now().Add(time.Hour)
	if err = s.SetDeclaredFact(ctx, domain.DeclaredFact{Scope: domain.FactDevice, Subject: "config-check", Kind: domain.KindAuditAck, Key: rep.Findings[0].RuleID, Reason: "<accepted>", ExpiresAt: expiry}); err != nil {
		t.Fatal(err)
	}
	counts, _ = s.ConfigCheckCounts(ctx, time.Now())
	if counts["unavailable"] != 1 {
		t.Fatal("changed ack left current result", counts)
	}
	rep, err = e.RecordConfigCheck(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	saved, _ = s.ConfigCheck(ctx, id)
	if len(rep.Acknowledged) == 0 || saved.Acknowledged != len(rep.Acknowledged) || saved.ValidUntil.After(expiry) {
		t.Fatal("ack evidence/expiry missing")
	}
	counts, _ = s.ConfigCheckCounts(ctx, expiry.Add(time.Second))
	if counts["unavailable"] != 1 {
		t.Fatal("expired ack left current result", counts)
	}
	if _, err = s.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: id, SHA256: "two", Reason: domain.ReasonManual}, snapshot.Compress(body), snapshot.Compress(body)); err != nil {
		t.Fatal(err)
	}
	counts, _ = s.ConfigCheckCounts(ctx, time.Now())
	if counts["unavailable"] != 1 {
		t.Fatal("new snapshot left current result", counts)
	}
	if _, err = e.RecordConfigCheck(ctx, id); err == nil {
		t.Fatal("unknown version must be refused")
	}
	saved, _ = s.ConfigCheck(ctx, id)
	if !saved.Complete || string(saved.Report) == "" {
		t.Fatal("prior report was lost")
	}
}

func TestConfigCheckIncompleteDoesNotClearFindings(t *testing.T) {
	for _, tc := range []struct{ name, version, extra string }{
		{"missing version", "", ""},
		{"unknown VLAN board", "7.24.2", "/interface ethernet switch vlan\nadd ports=ether1 vlan-id=20\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cap := &captureNotify{}
			e, s := testEngine(t, &fakeDialer{}, cap)
			ctx := context.Background()
			id, err := s.CreateDevice(ctx, domain.Device{Name: "router", Address: "unused", OSVersion: tc.version, Board: "unknown"})
			if err != nil {
				t.Fatal(err)
			}
			if err = s.UpdateDeviceFacts(ctx, id, domain.Device{OSVersion: tc.version, Board: "unknown"}); err != nil {
				t.Fatal(err)
			}
			if err = s.SetDeviceAuditFingerprint(ctx, id, "previous-findings"); err != nil {
				t.Fatal(err)
			}
			body := "/ip firewall filter\nadd action=drop chain=input\n/ip service\nset telnet disabled=yes\nset ftp disabled=yes\nset www disabled=yes\nset api disabled=yes\nset ssh address=10.0.0.0/8 disabled=no\nset reverse-proxy disabled=yes\n/ip ssh\nset strong-crypto=yes\n/system logging\nadd action=disk topics=critical\n/system ntp client\nset enabled=yes\n/system ntp client servers\nadd address=10.0.0.1\n" + tc.extra
			_, err = s.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: id, SHA256: "test", OSVersion: tc.version, Reason: domain.ReasonManual}, snapshot.Compress(body), snapshot.Compress(body))
			if err != nil {
				t.Fatal(err)
			}
			output, err := configAuditTask(ctx, e, domain.JobRun{DeviceID: id, Kind: domain.JobConfigAudit})
			if tc.version == "" {
				if err == nil {
					t.Fatal("unknown version allowed")
				}
				if len(cap.events) != 0 {
					t.Fatal("unknown version sent clearance")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(output, "incomplete") || strings.Contains(output, "clean") || len(cap.events) != 0 {
				t.Fatalf("false clearance: %q %+v", output, cap.events)
			}
			dev, _ := s.GetDevice(ctx, id)
			if dev.AuditFingerprint != "previous-findings" {
				t.Fatal("lost prior fingerprint")
			}
			c, _ := s.ConfigCheck(ctx, id)
			if c.Complete {
				t.Fatal("incomplete result marked complete")
			}
			counts, _ := s.ConfigCheckCounts(ctx, time.Now())
			if counts["unavailable"] != 1 {
				t.Fatal(counts)
			}
		})
	}
}

func TestConfigCheckIncompleteStillNotifiesKnownFindings(t *testing.T) {
	cap := &captureNotify{}
	e, s := testEngine(t, &fakeDialer{}, cap)
	ctx := context.Background()
	id, err := s.CreateDevice(ctx, domain.Device{Name: "mixed", Address: "unused", Board: "unknown"})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.UpdateDeviceFacts(ctx, id, domain.Device{OSVersion: "7.24.2"}); err != nil {
		t.Fatal(err)
	}
	body := "/ip service\nset telnet disabled=no\n/interface ethernet switch vlan\nadd ports=ether1 vlan-id=20\n"
	_, err = s.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: id, SHA256: "mixed", OSVersion: "7.24.2", Reason: domain.ReasonManual}, snapshot.Compress(body), snapshot.Compress(body))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		output, err := configAuditTask(ctx, e, domain.JobRun{DeviceID: id, Kind: domain.JobConfigAudit})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(output, "incomplete") || !strings.Contains(output, "finding(s)") {
			t.Fatal(output)
		}
		if len(cap.events) != 1 || cap.events[0].Type != "audit_findings" {
			t.Fatalf("known finding missing or repeated: %+v", cap.events)
		}
	}
}

func TestDoHConfigCheckStored(t *testing.T) {
	e, s := testEngine(t, &fakeDialer{}, nil)
	ctx := context.Background()
	id, err := s.CreateDevice(ctx, domain.Device{Name: "router", Address: "unused"})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.UpdateDeviceFacts(ctx, id, domain.Device{OSVersion: "7.24.2"}); err != nil {
		t.Fatal(err)
	}
	z := snapshot.Compress("/ip dns\nset use-doh-server=https://fixture.invalid/private-token\n")
	if _, err = s.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: id, SHA256: "fixture", OSVersion: "7.24.2", Reason: domain.ReasonManual, Sensitive: true}, z, z); err != nil {
		t.Fatal(err)
	}
	if _, err = e.RecordConfigCheck(ctx, id); err != nil {
		t.Fatal(err)
	}
	saved, err := s.ConfigCheck(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(saved.Report), "doh-verification-disabled") || strings.Contains(string(saved.Report), "private-token") || strings.Contains(string(saved.Report), "fixture.invalid") {
		t.Fatal("missing or unredacted saved DoH warning")
	}
}
