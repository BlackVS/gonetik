package mcpserver

import (
	"context"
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
