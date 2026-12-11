package webui

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/jobs"
	"github.com/BlackVS/gonetik/internal/securityfeed"
)

func TestSecurityPublisherTextEscapedAndFiltersBounded(t *testing.T) {
	h, st := testUI(t)
	ctx := context.Background()
	_, err := st.CreateDevice(ctx, domain.Device{Name: "router", Address: "unused"})
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now()
	ok, err := st.ClaimSecurityFeed(ctx, "mikrotik-security", "test", at, true)
	if err != nil || !ok {
		t.Fatal(err)
	}
	body, err := json.Marshal(securityfeed.Snapshot{ParserVersion: securityfeed.ParserVersion("mikrotik-security"), Format: 1, Source: "mikrotik-security", FetchedAt: at, Records: []securityfeed.Record{{Source: "mikrotik-security", ID: "notice", Title: "<script>bad()</script>", URL: "https://example.test/notice", Description: "<img src=x onerror=bad()>"}}})
	if err != nil {
		t.Fatal(err)
	}
	if err = st.FinishSecurityFeed(ctx, "mikrotik-security", "test", at, body, ""); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/ui/security/devices/1")
	if err != nil {
		t.Fatal(err)
	}
	text := readBody(resp)
	if resp.StatusCode != 200 || strings.Contains(text, "<script>bad()") || strings.Contains(text, "<img src=x") || !strings.Contains(text, "&lt;script&gt;") {
		t.Fatalf("unsafe/missing rendered evidence: status %d", resp.StatusCode)
	}
	resp, err = http.Get(srv.URL + "/ui/security?filter=invalid")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatalf("unknown filter accepted: %d", resp.StatusCode)
	}
}

func TestSecurityLegacyAndUnknownInventoryLabels(t *testing.T) {
	h, st := testUI(t)
	ctx := context.Background()
	id, err := st.CreateDevice(ctx, domain.Device{Name: "legacy", Address: "unused"})
	if err != nil {
		t.Fatal(err)
	}
	if err = st.UpdateDeviceFacts(ctx, id, domain.Device{OSVersion: "7.20"}); err != nil {
		t.Fatal(err)
	}
	report := jobs.DeviceSecurityReport{EvidenceClassified: true, VersionKnown: true, Version: "7.20", CheckedAt: time.Now(), SourcesHealthy: true}
	body, _ := json.Marshal(report)
	if err = st.SaveSecurityCheck(ctx, id, "7.20", report.CheckedAt, 0, 0, 0, 0, 0, true, body); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/ui/security", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `<span class="pill pill-idle">Needs recheck</span>`) {
		t.Fatal("legacy check missing recheck label")
	}
	at := time.Now()
	snapshot := securityfeed.Snapshot{ParserVersion: securityfeed.ParserVersion("cve-program"), Format: 1, Source: "cve-program", FetchedAt: at, Records: []securityfeed.Record{{Source: "cve-program", ID: "CVE-2099-10001", Title: "Supported range with unknown inventory", ApplicabilityState: securityfeed.EvidenceSupported, ApplicabilityComplete: true, Ranges: []securityfeed.VersionRange{{EndExcluding: "7.21"}}}}}
	put := func() {
		t.Helper()
		body, err := json.Marshal(snapshot)
		if err != nil {
			t.Fatal(err)
		}
		ok, err := st.ClaimSecurityFeed(ctx, snapshot.Source, "test", at, true)
		if err != nil || !ok {
			t.Fatalf("claim: %v %v", ok, err)
		}
		if err = st.FinishSecurityFeed(ctx, snapshot.Source, "test", at, body, ""); err != nil {
			t.Fatal(err)
		}
		at = at.Add(time.Millisecond)
	}
	put()
	if err = st.UpdateDeviceFacts(ctx, id, domain.Device{OSVersion: "unknown"}); err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/ui/security/devices/1", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Refresh inventory") || strings.Contains(w.Body.String(), "1 with unsupported conditions") || !strings.Contains(w.Body.String(), "Inventory version needs refresh") || !strings.Contains(w.Body.String(), "Supported range with unknown inventory") {
		t.Fatal("unknown inventory label misleading")
	}
	// The source table must distinguish old cached CNA evidence even before
	// another scheduled check has saved a new device summary.
	snapshot.Records[0].ApplicabilityState = ""
	put()
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/ui/security", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), securityfeed.ApplicabilityRefreshNotice) {
		t.Fatal("source table hid the legacy cache refresh requirement")
	}

}
