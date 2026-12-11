package mcpserver

import (
	"context"
	"encoding/json"
	"github.com/BlackVS/gonetik/internal/capability"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func toolCapability(name string) capability.ID {
	switch name {
	case "gonetik_preview_change", "gonetik_create_change_plan", "gonetik_apply_change_plan", "gonetik_rollback_change_plan":
		return capability.Changes
	case "gonetik_wg_analyze", "gonetik_wg_add_peer", "gonetik_wg_remove_peer", "gonetik_wg_set_peer_disabled":
		return capability.WireGuard
	case "gonetik_fw_model", "gonetik_fw_simulate", "gonetik_fw_drift", "gonetik_fw_render", "gonetik_fw_add_member", "gonetik_fw_remove_member":
		return capability.Firewall
	}
	return ""
}

func (s *Server) capabilityGate(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, request mcp.Request) (mcp.Result, error) {
		if method == "tools/call" {
			if params, ok := request.GetParams().(*mcp.CallToolParamsRaw); ok {
				if id := toolCapability(params.Name); id != "" {
					var caps capability.Set
					if s.Engine != nil {
						caps = s.Engine.Capabilities
					}
					if err := caps.Require(id); err != nil {
						raw, _ := json.Marshal(err)
						return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: string(raw)}}}, nil
					}
				}
			}
		}
		return next(ctx, method, request)
	}
}
