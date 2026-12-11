//go:build !gonetik_home && !gonetik_pro

package mcpserver

import "github.com/modelcontextprotocol/go-sdk/mcp"

// Unsupported operations are not advertised in tools/list.
func (*Server) registerManagementReadOnly(*mcp.Server) {}
func (*Server) registerManagementMutating(*mcp.Server) {}
