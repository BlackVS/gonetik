package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/configaudit"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/jobs"
	"github.com/BlackVS/gonetik/internal/securityfeed"
	"github.com/BlackVS/gonetik/internal/snapshot"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestSecurityConsumerMCPTransport(t *testing.T) {
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err = st.CreateDevice(ctx, domain.Device{Name: "offline", Address: "unreachable", OSVersion: "7.20"}); err != nil {
		t.Fatal(err)
	}
	if err = st.UpdateDeviceFacts(ctx, 1, domain.Device{OSVersion: "7.20"}); err != nil {
		t.Fatal(err)
	}
	beforeContact, err := st.GetDevice(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.DiscardHandler)
	srv := New(st, jobs.New(st, nil, nil, logger, 1), logger, false).build("test")
	clientT, serverT := mcp.NewInMemoryTransports()
	done := make(chan error, 1)
	go func() { done <- srv.Run(ctx, serverT) }()
	defer func() { cancel(); <-done }()
	client, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil).Connect(ctx, clientT, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	result, err := client.CallTool(ctx, &mcp.CallToolParams{Name: "gonetik_device_security", Arguments: map[string]any{"device": "offline"}})
	if err != nil || result.IsError {
		t.Fatalf("MCP call: %+v %v", result, err)
	}
	body, err := json.Marshal(result.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	var summary jobs.SecurityConsumerReport
	if err = json.Unmarshal(body, &summary); err != nil {
		t.Fatal(err)
	}
	if summary.ConfigurationAssessed || summary.View != "summary" || summary.Snapshot == "" || !summary.UntrustedEvidence || len(summary.Sources) != 5 {
		t.Fatalf("summary: %+v", summary)
	}
	result, err = client.CallTool(ctx, &mcp.CallToolParams{Name: "gonetik_device_security", Arguments: map[string]any{"device": "offline", "view": "findings", "snapshot": summary.Snapshot}})
	if err != nil || result.IsError {
		t.Fatalf("page: %+v %v", result, err)
	}
	result, err = client.CallTool(ctx, &mcp.CallToolParams{Name: "gonetik_device_security", Arguments: map[string]any{"device": "offline", "view": "findings", "snapshot": "stale"}})
	if err != nil || !result.IsError {
		t.Fatalf("stale snapshot accepted: %+v %v", result, err)
	}
	feeds, err := st.SecurityFeeds(ctx)
	if err != nil || len(feeds) != 0 {
		t.Fatal("MCP read fetched feeds", err)
	}
	// Populate the same real MCP connection with enough observations to cross
	// both list and detail boundaries. No network client or router is supplied.
	at := time.Now().UTC()
	for _, source := range []string{"mikrotik-security", "mikrotik-changelog"} {
		snapshot := securityfeed.Snapshot{ParserVersion: securityfeed.ParserVersion(source), Format: 1, Source: source, FetchedAt: at}
		for i := 0; i < 25; i++ {
			snapshot.Records = append(snapshot.Records, securityfeed.Record{Source: source, ID: fmt.Sprintf("fixture-%02d", i), Title: strings.Repeat("title ", 60), Description: strings.Repeat("untrusted <script> \u754c ", 1200)})
		}
		body, err := json.Marshal(snapshot)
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
	before, err := st.SecurityFeeds(ctx)
	if err != nil {
		t.Fatal(err)
	}
	call := func(view string, offset, index int, snapshot string) jobs.SecurityConsumerReport {
		t.Helper()
		result, err := client.CallTool(ctx, &mcp.CallToolParams{Name: "gonetik_device_security", Arguments: map[string]any{"device": "offline", "view": view, "offset": offset, "index": index, "snapshot": snapshot}})
		if err != nil || result.IsError {
			t.Fatalf("%s: %+v %v", view, result, err)
		}
		body, err := json.Marshal(result.StructuredContent)
		if err != nil {
			t.Fatal(err)
		}
		if len(body) > jobs.SecurityResponseLimit {
			t.Fatalf("oversized projection: %d", len(body))
		}
		var out jobs.SecurityConsumerReport
		if err = json.Unmarshal(body, &out); err != nil {
			t.Fatal(err)
		}
		if !out.UntrustedEvidence || len(out.Findings) != 0 || len(out.ReleaseNotes) != 0 {
			t.Fatal("unbounded or unlabeled evidence")
		}
		// The SDK duplicates the projection for text-only clients; the limit
		// applies to the projection, not the complete protocol envelope.
		if len(result.Content) != 1 {
			t.Fatalf("unexpected content: %+v", result.Content)
		}
		text, ok := result.Content[0].(*mcp.TextContent)
		if !ok {
			t.Fatal("missing compatibility text")
		}
		var compat any
		if err = json.Unmarshal([]byte(text.Text), &compat); err != nil {
			t.Fatal(err)
		}
		compatBody, err := json.Marshal(compat)
		if err != nil || string(compatBody) != string(body) {
			t.Fatal("text and structured content disagree", err)
		}
		if view == "summary" {
			envelope, err := json.Marshal(result)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("Populated summary: projection=%d bytes, MCP envelope=%d bytes", len(body), len(envelope))
		}
		return out
	}
	summary = call("summary", 0, 0, "")
	if summary.FindingCount != 25 || summary.ReleaseNoteCount != 25 || summary.ConfigurationAssessed {
		t.Fatalf("populated summary: %+v", summary)
	}
	for _, view := range []string{"findings", "release_notes"} {
		first := call(view, 0, 0, summary.Snapshot)
		if len(first.Items) != 20 || first.NextOffset == nil || *first.NextOffset != 20 {
			t.Fatal("first page boundary")
		}
		last := call(view, *first.NextOffset, 0, summary.Snapshot)
		if len(last.Items) != 5 || last.NextOffset != nil || last.Total != 25 {
			t.Fatal("last page boundary")
		}
		for i, item := range append(first.Items, last.Items...) {
			if item.Index != i || item.ID != fmt.Sprintf("fixture-%02d", i) || !item.PreviewTruncated {
				t.Fatalf("page lost identity: %+v", item)
			}
		}
	}
	for _, view := range []string{"finding", "release_note"} {
		var full strings.Builder
		offset, chunks := 0, 0
		for {
			part := call(view, offset, 0, summary.Snapshot)
			full.WriteString(part.Detail)
			chunks++
			if part.NextOffset == nil {
				break
			}
			if *part.NextOffset <= offset {
				t.Fatal("nonadvancing detail offset")
			}
			offset = *part.NextOffset
		}
		var rec securityfeed.Record
		if view == "finding" {
			var finding jobs.SecurityFinding
			if err = json.Unmarshal([]byte(full.String()), &finding); err != nil {
				t.Fatal(err)
			}
			if len(finding.Evidence) != 1 || finding.Evidence[0].Description != finding.Record.Description {
				t.Fatal("finding evidence lost")
			}
			rec = finding.Record
		} else if err = json.Unmarshal([]byte(full.String()), &rec); err != nil {
			t.Fatal(err)
		}
		if chunks < 2 || rec.ID != "fixture-00" || rec.Description != strings.Repeat("untrusted <script> \u754c ", 1200) {
			t.Fatalf("detail did not reconstruct: chunks=%d", chunks)
		}
	}
	after, err := st.SecurityFeeds(ctx)
	if err != nil || len(after) != len(before) {
		t.Fatal("source state changed", err)
	}
	for i := range before {
		if before[i].AttemptedAt != after[i].AttemptedAt || string(before[i].Snapshot) != string(after[i].Snapshot) {
			t.Fatal("MCP reads changed cached evidence")
		}
	}
	// A successful inventory contact can invalidate continuation even if its
	// finding counts remain unchanged. The real tool must report this safely.
	// Inventory timestamps have one-second precision. Cross that boundary explicitly.
	time.Sleep(time.Until(beforeContact.LastSeen.Add(time.Second)) + time.Millisecond)
	if err = st.UpdateDeviceFacts(ctx, 1, domain.Device{OSVersion: "7.20"}); err != nil {
		t.Fatal(err)
	}
	afterContact, err := st.GetDevice(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if beforeContact.OSVersion != afterContact.OSVersion || !afterContact.LastSeen.After(beforeContact.LastSeen) {
		t.Fatalf("contact fixture did not isolate time: before=%+v after=%+v", beforeContact, afterContact)
	}
	result, err = client.CallTool(ctx, &mcp.CallToolParams{Name: "gonetik_device_security", Arguments: map[string]any{"device": "offline", "view": "findings", "offset": 20, "snapshot": summary.Snapshot}})
	if err != nil || !result.IsError {
		t.Fatalf("changed inventory accepted: %+v %v", result, err)
	}
	encodedError, _ := json.Marshal(result.Content)
	if !strings.Contains(string(encodedError), jobs.ErrSecurityChanged.Error()) {
		t.Fatalf("wrong continuation error: %s", encodedError)
	}
}

func TestAuditMCPIncompleteStoredEvidence(t *testing.T) {
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	id, err := st.CreateDevice(ctx, domain.Device{Name: "partial", Address: "unreachable"})
	if err != nil {
		t.Fatal(err)
	}
	body := "/ip service\nset telnet disabled=no\n/interface ethernet switch vlan\nadd ports=ether2 switch=switch1 vlan-id=20\n"
	_, err = st.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: id, SHA256: "fixture", Reason: domain.ReasonManual}, snapshot.Compress(body), snapshot.Compress(body))
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.DiscardHandler)
	engine := jobs.New(st, nil, nil, logger, 1)
	baseline, err := engine.AuditDeviceConfig(ctx, id)
	if err != nil || len(baseline.Findings) < 2 {
		t.Fatalf("fixture: %+v %v", baseline, err)
	}
	ack := baseline.Findings[0]
	if err = st.SetDeclaredFact(ctx, domain.DeclaredFact{Scope: domain.FactDevice, Subject: "partial", Kind: domain.KindAuditAck, Key: ack.RuleID, Reason: "accepted in fixture", DeclaredBy: "operator"}); err != nil {
		t.Fatal(err)
	}
	srv := New(st, engine, logger, false).build("test")
	ct, stt := mcp.NewInMemoryTransports()
	done := make(chan error, 1)
	go func() { done <- srv.Run(ctx, stt) }()
	defer func() { cancel(); <-done }()
	client, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	for _, category := range []string{"all", "security", "legacy"} {
		result, err := client.CallTool(ctx, &mcp.CallToolParams{Name: "gonetik_config_audit", Arguments: map[string]any{"device": "partial", "category": category}})
		if err != nil || result.IsError {
			t.Fatalf("call: %+v %v", result, err)
		}
		data, _ := json.Marshal(result.StructuredContent)
		var report auditResult
		if err = json.Unmarshal(data, &report); err != nil {
			t.Fatal(err)
		}
		if report.Complete || len(report.Incomplete) == 0 || !strings.Contains(report.Note, "incomplete") {
			t.Fatalf("partial assessment lost: %s", data)
		}
		if category == "all" && (len(report.Findings) == 0 || len(report.Acknowledged) == 0) {
			t.Fatalf("findings/accepted risks lost: %s", data)
		}
	}

	result, err := client.CallTool(ctx, &mcp.CallToolParams{Name: "gonetik_device_security", Arguments: map[string]any{"device": "partial"}})
	if err != nil || result.IsError {
		t.Fatalf("security summary: %+v %v", result, err)
	}
	data, _ := json.Marshal(result.StructuredContent)
	var summary jobs.SecurityConsumerReport
	if err = json.Unmarshal(data, &summary); err != nil {
		t.Fatal(err)
	}
	security, err := engine.AuditDeviceConfig(ctx, id, configaudit.CatSecurity)
	if err != nil {
		t.Fatal(err)
	}
	if !summary.ConfigurationAssessed || summary.ConfigurationComplete || len(summary.ConfigurationIncomplete) != len(security.Incomplete) || summary.ConfigurationFindingCount != len(security.Findings) || summary.ConfigurationAcknowledgedCount != len(security.Acknowledged) {
		t.Fatalf("security-category summary mismatch: %s", data)
	}
	// A valid version does not make an unknown switch board assessable.
	id, err = st.CreateDevice(ctx, domain.Device{Name: "switch", Address: "unreachable"})
	if err != nil {
		t.Fatal(err)
	}
	if err = st.UpdateDeviceFacts(ctx, id, domain.Device{OSVersion: "7.24.2"}); err != nil {
		t.Fatal(err)
	}
	_, err = st.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: id, SHA256: "switch", OSVersion: "7.24.2", Reason: domain.ReasonManual}, snapshot.Compress(body), snapshot.Compress(body))
	if err != nil {
		t.Fatal(err)
	}
	result, err = client.CallTool(ctx, &mcp.CallToolParams{Name: "gonetik_config_audit", Arguments: map[string]any{"device": "switch", "category": "legacy"}})
	if err != nil || result.IsError {
		t.Fatalf("switch: %+v %v", result, err)
	}
	data, _ = json.Marshal(result.StructuredContent)
	var audit auditResult
	if err = json.Unmarshal(data, &audit); err != nil {
		t.Fatal(err)
	}
	if audit.Complete || audit.LegacyDeclined || len(audit.Incomplete) != 1 || !strings.Contains(audit.Incomplete[0], "board") {
		t.Fatalf("board limitation lost: %s", data)
	}
}
