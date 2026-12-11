//go:build !gonetik_pro

package webui

import (
	"github.com/BlackVS/gonetik/internal/capability"
	"github.com/BlackVS/gonetik/internal/domain"
	"net/http"
)

func (u *ui) copyPage(w http.ResponseWriter, r *http.Request) { u.unavailable(w, r, capability.S3) }

func (u *ui) copyEditor(w http.ResponseWriter, r *http.Request) { u.unavailable(w, r, capability.S3) }

func (u *ui) copyAction(w http.ResponseWriter, r *http.Request) { u.unavailable(w, r, capability.S3) }

func (u *ui) copyTargets(w http.ResponseWriter, r *http.Request) { u.unavailable(w, r, capability.S3) }

func (u *ui) copyRun(w http.ResponseWriter, r *http.Request) { u.unavailable(w, r, capability.S3) }

func (u *ui) s3Page(w http.ResponseWriter, r *http.Request) { u.unavailable(w, r, capability.S3) }

func (u *ui) s3Save(w http.ResponseWriter, r *http.Request) { u.unavailable(w, r, capability.S3) }

func (u *ui) s3Monitoring(w http.ResponseWriter, r *http.Request) { u.unavailable(w, r, capability.S3) }

func (u *ui) s3Action(w http.ResponseWriter, r *http.Request) { u.unavailable(w, r, capability.S3) }

func (u *ui) s3Alerts(w http.ResponseWriter, r *http.Request) { u.unavailable(w, r, capability.S3) }

func (u *ui) reportCreate(w http.ResponseWriter, r *http.Request) {
	u.unavailable(w, r, capability.ReportSchedule)
}
func (u *ui) reportConfirm(w http.ResponseWriter, r *http.Request, def domain.JobDefinition, action string) bool {
	u.unavailable(w, r, capability.ReportSchedule)
	return false
}
