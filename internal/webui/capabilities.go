package webui

import (
	"github.com/BlackVS/gonetik/internal/capability"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/edition"
	"github.com/BlackVS/gonetik/internal/jobs"
	"net/http"
)

// unavailable is a compatibility endpoint for a workflow absent from this
// binary. Authenticated routes still pass the normal session and CSRF checks.
func (u *ui) unavailable(w http.ResponseWriter, r *http.Request, id capability.ID) {
	err := (capability.Set{}).Require(id)
	w.Header().Set("X-Gonetik-Error", "capability_unavailable")
	u.fail(w, r, http.StatusForbidden, err.Error())
}

// binaryEdition identifies the running build independently of subscription status.
func binaryEdition() string {
	name := edition.Current().Name
	switch name {
	case "community":
		return "Community"
	case "home":
		return "Home"
	case "pro":
		return "Pro"
	case "full":
		return "Full"
	}
	return name
}

func hasCapability(id string) bool { return edition.Current().Capabilities.Has(capability.ID(id)) }

func (u *ui) needJobCapability(w http.ResponseWriter, r *http.Request, kind domain.JobKind) bool {
	var id capability.ID
	switch kind {
	case domain.JobDNSForwarders:
		if !jobs.ForwarderSchedules {
			u.fail(w, r, http.StatusForbidden, "DNS forwarder schedules require Pro")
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
	if hasCapability(string(id)) {
		return true
	}
	u.unavailable(w, r, id)
	return false
}

func jobAvailable(kind domain.JobKind) bool {
	if kind == domain.JobDNSForwarders {
		return jobs.ForwarderSchedules
	}
	switch kind {
	case domain.JobReport:
		return hasCapability(string(capability.ReportSchedule))
	case domain.JobExternalCopy:
		return hasCapability(string(capability.S3))
	default:
		return true
	}
}
