package mcpserver

import (
	"context"

	"github.com/BlackVS/gonetik/internal/jobs"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func (s *Server) deviceSecurity(ctx context.Context, _ *mcp.CallToolRequest, args SecurityArg) (*mcp.CallToolResult, jobs.SecurityConsumerReport, error) {
	dev, err := s.device(ctx, args.Device)
	if err != nil {
		return nil, jobs.SecurityConsumerReport{}, err
	}
	report, err := s.Engine.DeviceSecurity(ctx, dev.ID)
	if err != nil {
		return nil, jobs.SecurityConsumerReport{}, err
	}
	bounded, err := report.ConsumerView(jobs.SecurityQuery{View: args.View, Offset: args.Offset, Snapshot: args.Snapshot, Index: args.Index})
	return nil, bounded, err
}

// SecurityArg keeps the default assessment compact; detail retrieval is explicit.
type SecurityArg struct {
	Device   string `json:"device" jsonschema:"device name"`
	View     string `json:"view,omitempty" jsonschema:"summary (default), findings, release_notes, finding, or release_note"`
	Offset   int    `json:"offset,omitempty" jsonschema:"next_offset from previous response"`
	Snapshot string `json:"snapshot,omitempty" jsonschema:"snapshot from summary; required for detail and continuation"`
	Index    int    `json:"index,omitempty" jsonschema:"item index for finding or release_note detail"`
}
