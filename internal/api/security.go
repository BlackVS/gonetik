package api

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/BlackVS/gonetik/internal/jobs"
)

func (s *Server) deviceSecurity(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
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
	report, err := s.Engine.DeviceSecurity(r.Context(), id)
	if err != nil {
		s.writeErr(w, http.StatusInternalServerError, "cannot assess cached security evidence")
		return
	}
	q := jobs.SecurityQuery{View: r.URL.Query().Get("view"), Snapshot: r.URL.Query().Get("snapshot")}
	for key, dst := range map[string]*int{"offset": &q.Offset, "index": &q.Index} {
		if raw := r.URL.Query().Get(key); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil {
				s.writeErr(w, http.StatusBadRequest, "invalid Security pagination")
				return
			}
			*dst = n
		}
	}
	bounded, err := report.ConsumerView(q)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, jobs.ErrSecurityQuery) {
			status = http.StatusBadRequest
		}
		if errors.Is(err, jobs.ErrSecurityChanged) {
			status = http.StatusConflict
		}
		s.writeErr(w, status, err.Error())
		return
	}
	s.writeJSON(w, http.StatusOK, bounded)
}
