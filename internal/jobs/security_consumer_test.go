package jobs

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/securityfeed"
)

func TestSecurityConsumerFeedSizedBoundAndContinuation(t *testing.T) {
	r := DeviceSecurityReport{DeviceID: 1, SourcesHealthy: true, Version: "7.20", CheckedAt: time.Now()}
	for i := 0; i < 300; i++ {
		rec := securityfeed.Record{Source: "nvd", ID: fmt.Sprintf("CVE-2026-%05d", i), Title: strings.Repeat("title", 100), Description: strings.Repeat("untrusted <script> 🌍", 1000)}
		r.Findings = append(r.Findings, SecurityFinding{Record: rec, Evidence: []securityfeed.Record{rec}, Applicability: securityfeed.Unassessed})
		r.ReleaseNotes = append(r.ReleaseNotes, rec)
		r.Resolved = append(r.Resolved, rec.ID)
	}
	old, _ := json.Marshal(r)
	t.Logf("Original report: %d bytes", len(old))
	check := func(q SecurityQuery) SecurityConsumerReport {
		t.Helper()
		got, err := r.ConsumerView(q)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(got)
		if len(b) > SecurityResponseLimit {
			t.Fatalf("unbounded response %d", len(b))
		}
		if !got.UntrustedEvidence || len(got.Findings) != 0 || len(got.ReleaseNotes) != 0 || len(got.Resolved) != 0 {
			t.Fatal("unbounded or unlabeled evidence")
		}
		return got
	}
	summary := check(SecurityQuery{})
	b, _ := json.Marshal(summary)
	t.Logf("Default report: %d bytes", len(b))
	if len(b) > 8192 || strings.Contains(string(b), "<script>") {
		t.Fatal("default includes publisher bodies")
	}
	for _, view := range []string{"findings", "release_notes"} {
		q := SecurityQuery{View: view, Snapshot: summary.Snapshot}
		seen := 0
		for {
			p := check(q)
			for _, item := range p.Items {
				if item.Index != seen {
					t.Fatal("page skipped or repeated")
				}
				seen++
				if !item.PreviewTruncated {
					t.Fatal("large title not marked")
				}
			}
			if p.NextOffset == nil {
				break
			}
			q.Offset = *p.NextOffset
		}
		if seen != 300 {
			t.Fatal(seen)
		}
	}
	for _, view := range []string{"finding", "release_note"} {
		q := SecurityQuery{View: view, Snapshot: summary.Snapshot, Index: 2}
		var b strings.Builder
		for {
			p := check(q)
			b.WriteString(p.Detail)
			if p.NextOffset == nil {
				break
			}
			q.Offset = *p.NextOffset
		}
		var want []byte
		if view == "finding" {
			want, _ = json.Marshal(r.Findings[2])
		} else {
			want, _ = json.Marshal(r.ReleaseNotes[2])
		}
		if b.String() != string(want) {
			t.Fatal("detail did not reconstruct exactly")
		}
	}
	r.CheckedAt = time.Now().Add(time.Minute)
	if _, err := r.ConsumerView(SecurityQuery{View: "findings", Offset: 20, Snapshot: summary.Snapshot}); err != nil {
		t.Fatal("evaluation time invalidated continuation", err)
	}
	r.Findings[0].Fresh = true
	if _, err := r.ConsumerView(SecurityQuery{View: "findings", Offset: 20, Snapshot: summary.Snapshot}); !errors.Is(err, ErrSecurityChanged) {
		t.Fatal("changed evidence accepted", err)
	}
}

func TestSecurityConsumerRejectsInvalidQueries(t *testing.T) {
	r := DeviceSecurityReport{}
	for _, q := range []SecurityQuery{{View: "unknown"}, {Offset: -1}, {Index: -1}, {View: "findings", Offset: 1}, {View: "finding"}, {View: "summary", Offset: 1}, {View: "release_notes", Index: 1}, {View: "findings", Offset: int(^uint(0) >> 1), Snapshot: "bad"}} {
		if _, err := r.ConsumerView(q); err == nil {
			t.Fatalf("accepted %+v", q)
		}
	}
}

func TestSecurityConsumerConfigurationAvailability(t *testing.T) {
	for _, assessed := range []bool{false, true} {
		r := DeviceSecurityReport{}
		if assessed {
			r.Context.Configuration = &ConfigAuditReport{SnapshotID: 1, OK: true}
		}
		out, err := r.ConsumerView(SecurityQuery{})
		if err != nil {
			t.Fatal(err)
		}
		body, err := json.Marshal(out)
		if err != nil {
			t.Fatal(err)
		}
		var wire map[string]any
		if err = json.Unmarshal(body, &wire); err != nil {
			t.Fatal(err)
		}
		if wire["configuration_assessed"] != assessed || out.ConfigurationFindingCount != 0 || out.ConfigurationAcknowledgedCount != 0 || out.Context.Configuration != nil {
			t.Fatalf("unavailable and zero-finding assessment are indistinguishable: %s", body)
		}
	}
}

func TestSecurityConsumerMetadataInvalidatesContinuation(t *testing.T) {
	base := DeviceSecurityReport{InventoryCheckedAt: time.Now(), Sources: []SecuritySourceStatus{{Source: "nvd", AttemptedAt: "2026-11-27T00:00:00Z"}}}
	first, err := base.ConsumerView(SecurityQuery{})
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"inventory", "source_attempt"} {
		r := base
		r.Sources = append([]SecuritySourceStatus(nil), base.Sources...)
		if field == "inventory" {
			r.InventoryCheckedAt = r.InventoryCheckedAt.Add(time.Second)
		} else {
			r.Sources[0].AttemptedAt = "2026-11-27T06:00:00Z"
		}
		if _, err = r.ConsumerView(SecurityQuery{View: "findings", Snapshot: first.Snapshot}); !errors.Is(err, ErrSecurityChanged) {
			t.Fatalf("%s change did not invalidate continuation: %v", field, err)
		}
	}
}

func TestSecurityConsumerMetadataLimitAndUTF8Boundary(t *testing.T) {
	r := DeviceSecurityReport{Version: strings.Repeat("x", SecurityResponseLimit)}
	if _, err := r.ConsumerView(SecurityQuery{}); err == nil {
		t.Fatal("oversized metadata accepted")
	}
	r = DeviceSecurityReport{Findings: []SecurityFinding{{Record: securityfeed.Record{Title: strings.Repeat("\u754c", 100), Description: strings.Repeat("\u754c", 5000)}}}}
	summary, err := r.ConsumerView(SecurityQuery{})
	if err != nil {
		t.Fatal(err)
	}
	page, err := r.ConsumerView(SecurityQuery{View: "findings"})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items[0].Title) != 255 || !page.Items[0].PreviewTruncated {
		t.Fatal("preview split UTF-8")
	}
	full, _ := json.Marshal(r.Findings[0])
	middle := strings.Index(string(full), "\u754c") + 1
	for _, q := range []SecurityQuery{{View: "finding", Offset: middle, Snapshot: summary.Snapshot}, {View: "finding", Offset: len(full) + 1, Snapshot: summary.Snapshot}, {View: "finding", Index: 1, Snapshot: summary.Snapshot}, {View: "release_note", Snapshot: summary.Snapshot}, {View: "findings", Offset: 2, Snapshot: summary.Snapshot}} {
		if _, err := r.ConsumerView(q); !errors.Is(err, ErrSecurityQuery) {
			t.Fatalf("accepted invalid detail offset: %+v %v", q, err)
		}
	}
}
