package api

import (
	"github.com/BlackVS/gonetik/internal/edition"
	"github.com/go-chi/chi/v5"
	"net/http"
	"runtime"
	"strconv"

	"github.com/BlackVS/gonetik/internal/snapshot"
)

// VersionInfo identifies the running build; stamped via ldflags in main.
type VersionInfo struct {
	edition.Metadata
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	Date      string `json:"date"`
	GoVersion string `json:"go_version"`
}

// getVersion reports the running build. Authenticated (read scope): /healthz
// stays the only pre-auth endpoint, and it deliberately reveals nothing.
func (s *Server) getVersion(w http.ResponseWriter, _ *http.Request) {
	v := s.Version
	v.Metadata = edition.Info()
	if v.GoVersion == "" {
		v.GoVersion = runtime.Version()
	}
	s.writeJSON(w, http.StatusOK, v)
}

// dashboard returns the fleet summary aggregate for a landing page in one
// round trip.
func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	stats, err := s.Store.DashboardStats(r.Context())
	if err != nil {
		s.writeErr(w, http.StatusInternalServerError, "storage error")
		return
	}
	s.writeJSON(w, http.StatusOK, stats)
}

// crossDiff renders the structural diff between ANY two snapshots — two
// points of one router's history, or the latest configs of two different
// routers (drift between devices). The per-device endpoint keeps its
// same-device guard; this one exists precisely to relax it.
func (s *Server) crossDiff(w http.ResponseWriter, r *http.Request) {
	parse := func(name string) (int64, bool) {
		n, err := strconv.ParseInt(r.URL.Query().Get(name), 10, 64)
		if err != nil || n <= 0 {
			s.writeErr(w, http.StatusBadRequest, "invalid or missing "+name+" (a snapshot id)")
			return 0, false
		}
		return n, true
	}
	oldID, ok := parse("old")
	if !ok {
		return
	}
	newID, ok := parse("new")
	if !ok {
		return
	}

	side := func(snapID int64) (deviceName string, deviceID int64, canon string, ok bool) {
		meta, err := s.Store.GetSnapshotMeta(r.Context(), snapID)
		if err != nil {
			s.writeErr(w, http.StatusNotFound, "snapshot not found")
			return "", 0, "", false
		}
		dev, err := s.Store.GetDevice(r.Context(), meta.DeviceID)
		if err != nil {
			s.writeErr(w, http.StatusInternalServerError, "storage error")
			return "", 0, "", false
		}
		if !s.allowSensitiveBody(w, r, meta.Sensitive) {
			return "", 0, "", false
		}
		_, canonZ, err := s.Store.SnapshotBlobs(r.Context(), snapID)
		if err != nil {
			s.writeErr(w, http.StatusInternalServerError, "storage error")
			return "", 0, "", false
		}
		text, err := snapshot.Decompress(canonZ)
		if err != nil {
			s.writeErr(w, http.StatusInternalServerError, "decompress error")
			return "", 0, "", false
		}
		return dev.Name, dev.ID, text, true
	}
	oldDev, oldDevID, oldC, ok := side(oldID)
	if !ok {
		return
	}
	newDev, newDevID, newC, ok := side(newID)
	if !ok {
		return
	}
	var c snapshot.Canonicalizer
	diff := snapshot.Render(c.Diff(c.Canonicalize(oldC), c.Canonicalize(newC)))
	s.writeJSON(w, http.StatusOK, map[string]any{
		"old":  map[string]any{"snapshot_id": oldID, "device_id": oldDevID, "device": oldDev},
		"new":  map[string]any{"snapshot_id": newID, "device_id": newDevID, "device": newDev},
		"diff": diff,
	})
}

// notificationChannels describes the binary without accessing stored settings.
func (s *Server) notificationChannels(w http.ResponseWriter, r *http.Request) {
	var selector *string
	if id := chi.URLParam(r, "channel"); id != "" {
		selector = &id
	}
	result, err := edition.Current().Notifications.Channels(selector)
	if err != nil {
		s.writeJSON(w, http.StatusNotFound, map[string]string{"error": "notification channel unavailable"})
		return
	}
	s.writeJSON(w, http.StatusOK, result)
}
