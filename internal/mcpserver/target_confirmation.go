package mcpserver

import (
	"context"
	"fmt"

	"github.com/BlackVS/gonetik/internal/domain"
)

// Bind approval to the device's stored identity and connection settings, while
// passing current facts/status to execution. A name reused after deletion must
// not redirect an old approval to the replacement device.
func (s *Server) stageDevice(summary string, approved domain.Device, run func(context.Context, domain.Device) (string, error)) string {
	return s.stage(summary, func(ctx context.Context) (string, error) {
		current, err := s.Store.GetDevice(ctx, approved.ID)
		if err != nil {
			return "", fmt.Errorf("approved device %d is unavailable; request a new action: %w", approved.ID, err)
		}
		if current.InstanceID == "" || current.InstanceID != approved.InstanceID ||
			current.Name != approved.Name || current.Address != approved.Address || current.Port != approved.Port ||
			current.Driver != approved.Driver || current.CredentialID != approved.CredentialID {
			return "", fmt.Errorf("device %d identity or connection settings changed; request a new action", approved.ID)
		}
		return run(ctx, current)
	})
}
