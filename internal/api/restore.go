package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/deps/gosec2fa/intents"
)

func (s *Server) listBinaryBackups(w http.ResponseWriter, r *http.Request) {
	id, ok := s.pathID(w, r)
	if !ok {
		return
	}
	limit, offset, ok := s.pageParams(w, r)
	if !ok {
		return
	}
	backups, total, err := s.Store.ListBinaryBackupsPage(r.Context(), id, limit, offset)
	if err != nil {
		s.writeErr(w, http.StatusInternalServerError, "storage error")
		return
	}
	s.writePage(w, total, backups)
}

func (s *Server) enqueueBinaryBackup(w http.ResponseWriter, r *http.Request) {
	id, ok := s.pathID(w, r)
	if !ok {
		return
	}
	if s.Engine == nil {
		s.writeErr(w, http.StatusServiceUnavailable, "engine not running")
		return
	}
	if _, err := s.Store.GetDevice(r.Context(), id); err != nil {
		s.writeErr(w, http.StatusNotFound, "device not found")
		return
	}
	runID, added, err := s.Engine.Enqueue(r.Context(), domain.JobBinaryBackup, id, 0)
	if err != nil {
		s.writeErr(w, http.StatusInternalServerError, "enqueue error")
		return
	}
	s.audit(r, "binary_backup.enqueue", id, fmt.Sprintf(`{"run_id":%d}`, runID))
	s.writeJSON(w, http.StatusAccepted, map[string]any{"run_id": runID, "enqueued": added})
}

// restoreIntents holds pending restore confirmations (a destructive action
// requires a two-step confirm).
var restoreIntents = intents.NewStore[pendingRestore](confirmTTL)

type pendingRestore struct {
	DeviceID int64
	BackupID int64
}

// restore implements the two-step confirm: POST without a token returns an
// intent id + summary; POST with {"intent":"..."} executes it. Restores are
// destructive (reboot), so nothing runs until the caller echoes the intent.
func (s *Server) restore(w http.ResponseWriter, r *http.Request) {
	id, ok := s.pathID(w, r)
	if !ok {
		return
	}
	if s.Engine == nil {
		s.writeErr(w, http.StatusServiceUnavailable, "engine not running")
		return
	}
	var req struct {
		BackupID int64  `json:"backup_id"`
		Intent   string `json:"intent"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		s.writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.Intent == "" {
		// Step 1: validate and mint an intent.
		if req.BackupID == 0 {
			backups, err := s.Store.ListBinaryBackups(r.Context(), id, 1)
			if err != nil || len(backups) == 0 {
				s.writeErr(w, http.StatusBadRequest, "no binary backups for device")
				return
			}
			req.BackupID = backups[0].ID
		}
		meta, _, _, err := s.Store.GetBinaryBackup(r.Context(), req.BackupID)
		if err != nil || meta.DeviceID != id {
			s.writeErr(w, http.StatusBadRequest, "backup not found for device")
			return
		}
		intent := restoreIntents.Mint(pendingRestore{DeviceID: id, BackupID: req.BackupID})
		s.writeJSON(w, http.StatusOK, map[string]any{
			"intent":     intent,
			"backup_id":  req.BackupID,
			"os_version": meta.OSVersion,
			"size_bytes": meta.SizeBytes,
			"warning":    "restore reboots the device; POST again with this intent to proceed within 10 minutes",
		})
		return
	}

	// Step 2: consume the intent and execute.
	p, found := restoreIntents.Consume(req.Intent)
	if !found || p.DeviceID != id {
		s.writeErr(w, http.StatusBadRequest, "invalid or expired intent")
		return
	}
	s.audit(r, "restore.start", id, fmt.Sprintf(`{"backup_id":%d}`, p.BackupID))
	res, err := s.Engine.Restore(r.Context(), p.BackupID)
	if err != nil {
		s.audit(r, "restore.failed", id, fmt.Sprintf(`{"backup_id":%d,"error":%q}`, p.BackupID, err.Error()))
		s.writeEngineErr(w, err, http.StatusInternalServerError)
		return
	}
	s.audit(r, "restore.done", id, fmt.Sprintf(`{"backup_id":%d,"pre_restore_id":%d}`, p.BackupID, res.PreBackupID))
	s.writeJSON(w, http.StatusOK, map[string]any{
		"restored_from":  res.RestoredFrom,
		"pre_restore_id": res.PreBackupID,
		"version":        res.Version,
	})
}

func (s *Server) audit(r *http.Request, action string, deviceID int64, detail string) {
	actor, _ := r.Context().Value(actorKey).(string)
	_ = s.Store.AppendAudit(r.Context(), domain.AuditEntry{
		Actor: "api:" + actor, Action: action, DeviceID: deviceID, Detail: detail, Mutating: true,
	})
}
