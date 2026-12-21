package jobs

import (
	"errors"
	"github.com/BlackVS/gonetik/internal/capability"
	"github.com/BlackVS/gonetik/internal/domain"
)

// CheckJobCapability is shared by admission, scheduling, dispatch and UI status.
// Compiled local functionality never depends on a subscription's expiry date.
func (e *Engine) CheckJobCapability(kind domain.JobKind) error {
	switch kind {
	case domain.JobDNSForwarders:
		if !ForwarderSchedules {
			return errors.New("DNS forwarder schedules require Pro")
		}
	case domain.JobExternalCopy:
		if e.ExternalCopies == nil {
			return (capability.Set{}).Require(capability.S3)
		}
	case domain.JobReport:
		if e.Reports == nil {
			return (capability.Set{}).Require(capability.ReportSchedule)
		}
	}
	return nil
}
func (e *Engine) unavailableJobKinds() []domain.JobKind {
	var out []domain.JobKind
	for _, kind := range []domain.JobKind{domain.JobExternalCopy, domain.JobReport, domain.JobDNSForwarders} {
		if e.CheckJobCapability(kind) != nil {
			out = append(out, kind)
		}
	}
	return out
}
