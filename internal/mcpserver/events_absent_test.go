//go:build !gonetik_pro || gonetik_bridge

package mcpserver

import (
	"context"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"log/slog"
	"testing"
	"time"
)

func TestEventsAbsent(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	srv := New(nil, nil, slog.Default(), true).build("test")
	ct, st := mcp.NewInMemoryTransports()
	go srv.Run(ctx, st)
	c, err := mcp.NewClient(&mcp.Implementation{Name: "client", Version: "0"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	tools, err := c.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range tools.Tools {
		if tool.Name == "gonetik_device_events" {
			t.Fatal("events exposed")
		}
	}
	if result, err := c.CallTool(ctx, &mcp.CallToolParams{Name: "gonetik_device_events"}); err == nil && !result.IsError {
		t.Fatal("call succeeded")
	}
}
