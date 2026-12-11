package jobs

import (
	"context"
	"github.com/BlackVS/gonetik/internal/securityview"
	"strings"

	"github.com/BlackVS/gonetik/internal/configaudit"
)

// SecurityContext uses existing local evidence only. It does not claim that a
// stored backup is restorable or that configuration findings establish ISO
// compliance. Router connectivity and restoration are separate observations.
type SecurityContext = securityview.SecurityContext

func (e *Engine) securityContext(ctx context.Context, id int64) SecurityContext {
	out := SecurityContext{ConfigurationStatus: "No readable configuration evidence.", BinaryStatus: "No recorded binary backup."}
	snapshotID, err := e.Store.LatestCollectedSnapshot(ctx, id)
	if err == nil && snapshotID > 0 {
		meta, err := e.Store.GetSnapshotMeta(ctx, snapshotID)
		if err == nil {
			out.ConfigurationCheckedAt = meta.CheckedAt
			if out.ConfigurationCheckedAt.IsZero() {
				out.ConfigurationCheckedAt = meta.TakenAt
			}
			report, err := e.AuditDeviceConfig(ctx, id, configaudit.CatSecurity)
			if err == nil {
				out.Configuration = &report
				out.ConfigurationStatus = "Assessed stored security-category configuration checks; review the evidence timestamp."
				if len(report.Incomplete) > 0 {
					out.ConfigurationStatus = "Incomplete security-category configuration assessment: " + strings.Join(report.Incomplete, " ")
				}
			}
		}
	}
	backups, err := e.Store.ListBinaryBackups(ctx, id, 1)
	if err != nil {
		out.BinaryStatus = "Backup evidence could not be read."
	} else if len(backups) > 0 {
		out.BinaryBackupID = backups[0].ID
		out.BinaryTakenAt = backups[0].TakenAt
		out.BinaryStatus = "Stored binary backup exists; restoration is not verified by this check."
	}
	return out
}
