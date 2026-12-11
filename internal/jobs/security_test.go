package jobs

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/securityfeed"
)

func TestSecurityCachedEvidenceAndFailedRefresh(t *testing.T) {
	e, st := testEngine(t, &fakeDialer{fails: true}, nil)
	ctx := context.Background()
	id, err := st.CreateDevice(ctx, domain.Device{Name: "router", Address: "unreachable"})
	if err != nil {
		t.Fatal(err)
	}
	if err = st.UpdateDeviceFacts(ctx, id, domain.Device{OSVersion: "7.20"}); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Add(-time.Minute)
	put := func(source string, value any) {
		t.Helper()
		body, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		ok, err := st.ClaimSecurityFeed(ctx, source, "seed", at, true)
		if err != nil || !ok {
			t.Fatalf("claim: %v %v", ok, err)
		}
		if err = st.FinishSecurityFeed(ctx, source, "seed", at, body, ""); err != nil {
			t.Fatal(err)
		}
	}
	put("nvd", securityfeed.Snapshot{ParserVersion: securityfeed.ParserVersion("nvd"), Format: 1, Source: "nvd", FetchedAt: at, Records: []securityfeed.Record{
		{Source: "nvd", ID: "CVE-2026-10001", ApplicabilityComplete: true, Ranges: []securityfeed.VersionRange{{EndExcluding: "7.21"}}},
		{Source: "nvd", ID: "CVE-2026-10002", ApplicabilityComplete: true, Ranges: []securityfeed.VersionRange{{EndExcluding: "7.19"}}},
	}})
	put("mikrotik-security", securityfeed.Snapshot{ParserVersion: securityfeed.ParserVersion("mikrotik-security"), Format: 1, Source: "mikrotik-security", FetchedAt: at, Records: []securityfeed.Record{
		{Source: "mikrotik-security", ID: "vendor-notice", CVEReferences: []string{"CVE-2026-10001"}},
	}})
	put("cisa-kev", map[string]bool{"CVE-2026-10001": true})
	put("mikrotik-changelog", securityfeed.Snapshot{ParserVersion: securityfeed.ParserVersion("mikrotik-changelog"), Format: 1, Source: "mikrotik-changelog", FetchedAt: at})
	put("cve-program", securityfeed.Snapshot{ParserVersion: securityfeed.ParserVersion("cve-program"), Format: 1, Source: "cve-program", FetchedAt: at})
	report, err := e.DeviceSecurity(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if !report.SourcesHealthy || report.Affected != 1 || report.Unassessed != 1 || len(report.Findings) != 2 {
		t.Fatalf("unexpected assessment: %+v", report)
	}
	if !report.Findings[0].Record.KnownExploited || report.Findings[1].Record.KnownExploited {
		t.Fatal("prose reference was treated as a confirmed exploitation identity")
	}
	ok, err := st.ClaimSecurityFeed(ctx, "nvd", "failure", time.Now(), true)
	if err != nil || !ok {
		t.Fatalf("claim: %v %v", ok, err)
	}
	if err = st.FinishSecurityFeed(ctx, "nvd", "failure", time.Now(), nil, "Refresh failed."); err != nil {
		t.Fatal(err)
	}
	report, err = e.DeviceSecurity(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if report.SourcesHealthy || report.Affected != 1 || len(report.Findings) != 2 {
		t.Fatalf("failed refresh erased evidence or claimed healthy sources: %+v", report)
	}
}

func TestSecurityNoEvidenceIsNotClean(t *testing.T) {
	e, st := testEngine(t, &fakeDialer{fails: true}, nil)
	ctx := context.Background()
	id, err := st.CreateDevice(ctx, domain.Device{Name: "unknown", Address: "unreachable"})
	if err != nil {
		t.Fatal(err)
	}
	report, err := e.DeviceSecurity(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if report.SourcesHealthy || len(report.Sources) != 5 {
		t.Fatalf("missing feeds reported healthy: %+v", report)
	}
}
