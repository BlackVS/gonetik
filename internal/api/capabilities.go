package api

import (
	"github.com/BlackVS/gonetik/internal/capability"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/jobs"
	"net/http"
)

// Registered after authentication and the route's scope, before body parsing,
// intent creation, state mutation or device access.
func (s *Server) requireCapability(id capability.ID) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var caps capability.Set
			if s.Engine != nil {
				caps = s.Engine.Capabilities
			}
			if err := caps.Require(id); err != nil {
				s.writeJSON(w, http.StatusForbidden, err)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func (s *Server) needJobCapability(w http.ResponseWriter, kind domain.JobKind) bool {
	var id capability.ID
	switch kind {
	case domain.JobDNSForwarders:
		if !jobs.ForwarderSchedules {
			s.writeJSON(w, http.StatusForbidden, map[string]string{"error": "DNS forwarder schedules require Pro"})
			return false
		}
		return true
	case domain.JobReport:
		id = capability.ReportSchedule
	case domain.JobExternalCopy:
		id = capability.S3
	default:
		return true
	}
	var caps capability.Set
	if s.Engine != nil {
		caps = s.Engine.Capabilities
	}
	if err := caps.Require(id); err != nil {
		s.writeJSON(w, http.StatusForbidden, err)
		return false
	}
	return true
}
