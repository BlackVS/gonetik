package webui

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/securityfeed"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

func seedSecurityPresentation(t *testing.T, st *sqlite.Store) {
	t.Helper()
	ctx := context.Background()
	at := time.Now()
	id, err := st.CreateDevice(ctx, domain.Device{Name: "Example router", Address: "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	if err = st.UpdateDeviceFacts(ctx, id, domain.Device{OSVersion: "7.24.2"}); err != nil {
		t.Fatal(err)
	}
	var records []securityfeed.Record
	known := map[string]bool{}
	for _, id := range []string{"CVE-2026-67279", "CVE-2026-67277", "CVE-2018-7445", "CVE-2026-67278", "CVE-2026-86060"} {
		b, err := os.ReadFile("../securityfeed/testdata/" + id + ".json")
		if err != nil {
			t.Fatal(err)
		}
		rec, err := securityfeed.ParseCVE(bytes.NewReader(b), id)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, rec)
		known[id] = id != "CVE-2026-67278"
	}
	// Test escaping at the final HTML boundary, independently of JSON escaping.
	records[0].ConditionDetails += "<script>window.unsafeFeed=true</script>"
	for _, source := range []string{"cve-program", "nvd", "cisa-kev", "mikrotik-security", "mikrotik-changelog"} {
		snap := securityfeed.Snapshot{ParserVersion: securityfeed.ParserVersion(source), Format: 1, Source: source, FetchedAt: at}
		if source == "cve-program" {
			snap.Records = records
		}
		if source == "nvd" {
			snap.Records = []securityfeed.Record{{Source: source, ID: "CVE-2018-7445", Title: "CVE-2018-7445", ApplicabilityState: securityfeed.EvidenceDeclined, ApplicabilityReason: "The configuration has unsupported conditions.", ConditionDetails: "{\"operator\":\"AND\"}"}}
		}
		var data any = snap
		if source == "cisa-kev" {
			data = known
		}
		b, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		ok, err := st.ClaimSecurityFeed(ctx, source, "seed", at, true)
		if err != nil || !ok {
			t.Fatalf("claim: %v %v", ok, err)
		}
		if err = st.FinishSecurityFeed(ctx, source, "seed", at, b, ""); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSecurityPresentationUsesInstalledApplicability(t *testing.T) {
	h, st := testUI(t)
	seedSecurityPresentation(t, st)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/ui/security/devices/1", nil))
	s := w.Body.String()
	for _, want := range []string{"Affected installed version", "Applicability uncertain", "Conflicting evidence", "7.25.1", "Neither representation is selected", "this does not mean no fix exists", "&lt;script&gt;", "{\n  &#34;operator&#34;: &#34;AND&#34;\n}"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %s", want)
		}
	}
	if w.Code != 200 || strings.Count(s, `class="pill pill-bad"`) != 1 || strings.Contains(s, "No explicit fixed release") || strings.Contains(s, "CVE-2026-86060") || strings.Contains(s, "<script>window.unsafeFeed") {
		t.Fatal("misleading or unsafe presentation")
	}
	if strings.Index(s, "CVE-2026-67278") > strings.Index(s, "CVE-2026-67279") {
		t.Fatal("uncertain exploitation outranks confirmed affected version")
	}
}

func TestSecurityPresentationExcludesAgreedFixedVersions(t *testing.T) {
	h, st := testUI(t)
	seedSecurityPresentation(t, st)
	if err := st.UpdateDeviceFacts(context.Background(), 1, domain.Device{OSVersion: "7.25.2"}); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/ui/security/devices/1", nil))
	s := w.Body.String()
	if w.Code != 200 || strings.Contains(s, "CVE-2026-67279") || strings.Contains(s, "CVE-2026-67277") || strings.Contains(s, "CVE-2026-86060") {
		t.Fatal("agreed exclusions still shown as findings")
	}
	if !strings.Contains(s, "CVE-2018-7445") {
		t.Fatal("unsupported conditions silently cleared")
	}
}

func TestPublisherJSONFormattingBound(t *testing.T) {
	deep := strings.Repeat("[", 2000) + "0" + strings.Repeat("]", 2000)
	for _, input := range []string{deep, `{"truncated":`, `{"text":"<script>unsafe()</script>","nested":[1,2]}`} {
		formatted := prettyJSON(input)
		if len(formatted) > 16<<10 {
			t.Fatal("publisher display expanded beyond its bound")
		}
		if input == deep && formatted != input {
			t.Fatal("deep conditions should remain compact")
		}
	}
	h, st := testUI(t)
	seedSecurityPresentation(t, st)
	at := time.Now()
	b, _ := json.Marshal(securityfeed.Snapshot{Format: 1, Source: "nvd", ParserVersion: securityfeed.ParserVersion("nvd"), FetchedAt: at, Records: []securityfeed.Record{{Source: "nvd", ID: "CVE-2018-7445", Title: "Nested publisher data", ApplicabilityState: securityfeed.EvidenceDeclined, ConditionDetails: deep}}})
	ok, err := st.ClaimSecurityFeed(context.Background(), "nvd", "deep", at, true)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	if err = st.FinishSecurityFeed(context.Background(), "nvd", "deep", at, b, ""); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/ui/security/devices/1", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), deep) || w.Body.Len() > 100<<10 {
		t.Fatal("HTML boundary expanded publisher data", w.Code, w.Body.Len())
	}
}
