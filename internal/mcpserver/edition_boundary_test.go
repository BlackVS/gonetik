package mcpserver

import (
	"context"
	"encoding/json"
	"github.com/BlackVS/gonetik/internal/edition"
	"github.com/BlackVS/gonetik/internal/notify"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestMissingModuleMCPCallRefusesBeforeStaging(t *testing.T) {
	s := New(nil, nil, slog.New(slog.DiscardHandler), true)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	clientT, serverT := mcp.NewInMemoryTransports()
	server, err := s.build("test").Connect(ctx, serverT, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	client, err := mcp.NewClient(&mcp.Implementation{Name: "edition-test", Version: "1"}, nil).Connect(ctx, clientT, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	list, err := client.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range list.Tools {
		if toolCapability(tool.Name) != "" {
			t.Fatalf("unavailable tool advertised: %s", tool.Name)
		}
	}
	for _, name := range []string{"gonetik_create_change_plan", "gonetik_wg_add_peer", "gonetik_fw_add_member"} {
		result, err := client.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: map[string]any{}})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !result.IsError || len(result.Content) != 1 {
			t.Fatalf("missing error: %+v", result)
		}
		text, ok := result.Content[0].(*mcp.TextContent)
		if !ok || !strings.Contains(text.Text, "capability_unavailable") {
			t.Fatalf("untyped refusal: %+v", result)
		}
	}
	if len(s.pending) != 0 {
		t.Fatal("unavailable request staged an action")
	}
}

func TestNotificationChannelsMCP(t *testing.T) {
	s := New(nil, nil, slog.New(slog.DiscardHandler), false)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	clientT, serverT := mcp.NewInMemoryTransports()
	server, err := s.build("test").Connect(ctx, serverT, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	client, err := mcp.NewClient(&mcp.Implementation{Name: "edition-test", Version: "1"}, nil).Connect(ctx, clientT, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	list, err := client.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}

	const name = "gonetik_notification_channels"
	advertised := false
	for _, tool := range list.Tools {
		if tool.Name == name {
			advertised = true
		}
	}
	root := edition.Current()
	if advertised != (root.Name != "community") {
		t.Fatal(root.Name, advertised)
	}
	if !advertised {
		return
	}
	for _, id := range []string{"*", "email", "telegram", "webhook", "", "EMAIL", "missing"} {
		args := map[string]any{}
		var selector *string
		if id != "*" {
			args["id"] = id
			selector = &id
		}
		expected, lookupErr := root.Notifications.Channels(selector)
		result, err := client.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			t.Fatal(err)
		}
		if result.IsError != (lookupErr != nil) {
			t.Fatalf("ID %q: %+v", id, result)
		}
		if result.IsError {
			if len(result.Content) != 1 || result.Content[0].(*mcp.TextContent).Text != "notification channel unavailable" {
				t.Fatal(result.Content)
			}
			continue
		}
		data, err := json.Marshal(result.StructuredContent)
		var got notify.ChannelList
		if err != nil || json.Unmarshal(data, &got) != nil || len(got.Channels) != len(expected.Channels) {
			t.Fatalf("%s: %s", id, data)
		}
		actual, _ := json.Marshal(got)
		want, _ := json.Marshal(expected)
		if string(actual) != string(want) {
			t.Fatalf("unexpected schema: %s", data)
		}
	}
}
