package api

import (
	"fmt"

	"net/http"

	"github.com/BlackVS/gonetik/internal/domain"
)

// targetsSpec is the request form of a target selector: device names (not
// ids) plus tags and groups.
type targetsSpec struct {
	Devices []string `json:"devices"`
	Tags    []string `json:"tags"`
	Groups  []string `json:"groups"`
}

// resolveSelector turns a request's targets into a domain selector, mapping
// device names to ids.
func (s *Server) resolveSelector(r *http.Request, t targetsSpec) (domain.TargetSelector, error) {
	sel := domain.TargetSelector{Tags: t.Tags, Groups: t.Groups}
	for _, name := range t.Devices {
		dev, err := s.Store.DeviceByName(r.Context(), name)
		if err != nil {
			return sel, fmt.Errorf("device %q not found", name)
		}
		sel.Devices = append(sel.Devices, dev.ID)
	}
	return sel, nil
}
