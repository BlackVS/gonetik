package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/jobs"
	"github.com/BlackVS/gonetik/internal/securityfeed"
	"github.com/BlackVS/gonetik/internal/snapshot"
)

func TestSecurityReadScopeAndMissingEvidence(t *testing.T) {
	s, st := newTestServer(t)
	s.Engine = &jobs.Engine{Store: st}
	id, err := st.CreateDevice(context.Background(), domain.Device{Name: "offline", Address: "unreachable"})
	if err != nil {
		t.Fatal(err)
	}
	read := mintToken(t, st, []string{"read"})
	write := mintToken(t, st, []string{"write"})
	h := s.Handler()
	for _, tc := range []struct {
		token string
		id    int64
		want  int
	}{
		{"", id, 401}, {write, id, 403}, {read, id + 1, 404}, {read, id, 200},
	} {
		r := httptest.NewRequest("GET", fmt.Sprintf("/api/v1/devices/%d/security", tc.id), nil)
		if tc.token != "" {
			r.Header.Set("Authorization", "Bearer "+tc.token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatalf("status %d: %s; want %d", w.Code, w.Body.String(), tc.want)
		}
		if w.Code == 200 {
			var report jobs.SecurityConsumerReport
			if err := json.Unmarshal(w.Body.Bytes(), &report); err != nil {
				t.Fatal(err)
			}
			if report.DeviceID != id || report.SourcesHealthy || len(report.Sources) != 5 || report.ConfigurationAssessed {
				t.Fatalf("unexpected report: %+v", report)
			}
			if w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("missing cache boundary")
			}
		}
	}
	feeds, err := st.SecurityFeeds(context.Background())
	if err != nil || len(feeds) != 0 {
		t.Fatalf("read endpoint fetched sources: %v", err)
	}
}

func TestSecurityConsumerHTTPPagination(t *testing.T) {
	s, st := newTestServer(t)
	s.Engine = &jobs.Engine{Store: st}
	ctx := context.Background()
	id, err := st.CreateDevice(ctx, domain.Device{Name: "offline", Address: "unreachable"})
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC()
	records := []securityfeed.Record{}
	for i := 0; i < 25; i++ {
		records = append(records, securityfeed.Record{Source: "mikrotik-security", ID: fmt.Sprint(i), Description: strings.Repeat("publisher body", 2000)})
	}
	body, _ := json.Marshal(securityfeed.Snapshot{ParserVersion: securityfeed.ParserVersion("mikrotik-security"), Format: 1, Source: "mikrotik-security", FetchedAt: at, Records: records})
	ok, err := st.ClaimSecurityFeed(ctx, "mikrotik-security", "seed", at, true)
	if err != nil || !ok {
		t.Fatal(err)
	}
	if err = st.FinishSecurityFeed(ctx, "mikrotik-security", "seed", at, body, ""); err != nil {
		t.Fatal(err)
	}
	beforeFeeds, err := st.SecurityFeeds(ctx)
	if err != nil {
		t.Fatal(err)
	}
	read := mintToken(t, st, []string{"read"})
	write := mintToken(t, st, []string{"write"})
	h := s.Handler()
	call := func(query, token string, want int) jobs.SecurityConsumerReport {
		t.Helper()
		req := httptest.NewRequest("GET", fmt.Sprintf("/api/v1/devices/%d/security?%s", id, query), nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("%s: %d %s", query, w.Code, w.Body.String())
		}
		var out jobs.SecurityConsumerReport
		if want == 200 {
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
				t.Fatal(err)
			}
			if w.Body.Len() > jobs.SecurityResponseLimit+1 {
				t.Fatal("oversized response")
			}
		}
		return out
	}
	summary := call("", read, 200)
	if summary.FindingCount != 25 || len(summary.Findings) != 0 {
		t.Fatalf("summary: %+v", summary)
	}
	p := call("view=findings&snapshot="+summary.Snapshot, read, 200)
	if len(p.Items) != 20 || p.NextOffset == nil {
		t.Fatal("missing page")
	}
	next := call(fmt.Sprintf("view=findings&offset=%d&snapshot=%s", *p.NextOffset, summary.Snapshot), read, 200)
	if len(next.Items) != 5 || next.NextOffset != nil {
		t.Fatal("bad continuation")
	}
	detail := "view=finding&index=0&snapshot=" + url.QueryEscape(summary.Snapshot)
	call(detail, "", 401)
	call(detail, write, 403)
	d := call(detail, read, 200)
	if d.Detail == "" || d.NextOffset == nil {
		t.Fatal("missing detail chunks")
	}
	call("view=findings&offset=1", read, 400)
	call("offset=wrong", read, 400)
	call("view=findings&snapshot=stale", read, 409)
	feeds, err := st.SecurityFeeds(ctx)
	if err != nil || len(feeds) != 1 || feeds[0].AttemptedAt != beforeFeeds[0].AttemptedAt {
		t.Fatal("read altered source state", err)
	}
}

// Exercise the stored snapshot and HTTP projection, not a fabricated report.
func TestSecurityStoredConfigurationCompleteness(t *testing.T) {
	for _, version := range []string{"7.24.2", "", "invalid", "7.25beta!", "0.0"} {
		t.Run("version="+version, func(t *testing.T) {
			s, st := newTestServer(t)
			s.Engine = &jobs.Engine{Store: st}
			ctx := context.Background()
			id, err := st.CreateDevice(ctx, domain.Device{Name: "offline", Address: "unreachable", OSVersion: "7.24.2"})
			if err != nil {
				t.Fatal(err)
			}
			if err = st.UpdateDeviceFacts(ctx, id, domain.Device{OSVersion: "7.24.2"}); err != nil {
				t.Fatal(err)
			}
			body := "/ip service\nset telnet disabled=no\n"
			_, err = st.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: id, SHA256: "fixture", OSVersion: version, Reason: domain.ReasonManual}, snapshot.Compress(body), snapshot.Compress(body))
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest("GET", fmt.Sprintf("/api/v1/devices/%d/security", id), nil)
			r.Header.Set("Authorization", "Bearer "+mintToken(t, st, []string{"read"}))
			w := httptest.NewRecorder()
			s.Handler().ServeHTTP(w, r)
			if w.Code != 200 {
				t.Fatalf("%d: %s", w.Code, w.Body.String())
			}
			var report jobs.SecurityConsumerReport
			if err := json.Unmarshal(w.Body.Bytes(), &report); err != nil {
				t.Fatal(err)
			}
			complete := version == "7.24.2"
			if !report.ConfigurationAssessed || report.ConfigurationComplete != complete || (len(report.ConfigurationIncomplete) == 0) != complete {
				t.Fatalf("completeness lost: %+v", report)
			}
		})
	}
}
