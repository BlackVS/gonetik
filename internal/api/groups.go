package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/go-chi/chi/v5"
)

// listGroups returns all device groups with member counts.
func (s *Server) listGroups(w http.ResponseWriter, r *http.Request) {
	groups, err := s.Store.ListGroups(r.Context())
	if err != nil {
		s.writeErr(w, http.StatusInternalServerError, "storage error")
		return
	}
	s.writeJSON(w, http.StatusOK, groups)
}

// createGroup makes a device group (canary groups seed campaign wave 0).
func (s *Server) createGroup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name   string `json:"name"`
		Canary bool   `json:"canary"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Name == "" {
		s.writeErr(w, http.StatusBadRequest, `body must be {"name": "...", "canary": bool}`)
		return
	}
	id, err := s.Store.CreateGroup(r.Context(), req.Name, req.Canary)
	if err != nil {
		s.writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, "group.create", 0, fmt.Sprintf(`{"group_id":%d,"name":%q,"canary":%t}`, id, req.Name, req.Canary))
	s.writeJSON(w, http.StatusCreated, map[string]any{"group_id": id})
}

// deleteGroup removes an empty group; devices are untouched and campaign references
// are detached. Low-stakes, so no two-step intent.
func (s *Server) deleteGroup(w http.ResponseWriter, r *http.Request) {
	id, ok := s.pathID(w, r)
	if !ok {
		return
	}
	if err := s.Store.DeleteGroup(r.Context(), id); err != nil {
		if errors.Is(err, sqlite.ErrGroupNotEmpty) || errors.Is(err, sqlite.ErrAutomaticGroup) {
			s.writeErr(w, http.StatusConflict, err.Error())
			return
		}
		s.writeErr(w, http.StatusInternalServerError, "storage error")
		return
	}
	s.audit(r, "group.delete", 0, fmt.Sprintf(`{"group_id":%d}`, id))
	s.writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

// updateGroupMembers adds and/or removes devices (by name) in one call.
func (s *Server) updateGroupMembers(w http.ResponseWriter, r *http.Request) {
	id, ok := s.pathID(w, r)
	if !ok {
		return
	}
	if err := s.Store.RequireExplicitGroup(r.Context(), id); err != nil {
		s.writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req struct {
		Add    []string `json:"add"`
		Remove []string `json:"remove"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	resolve := func(name string) (int64, bool) {
		dev, err := s.Store.DeviceByName(r.Context(), name)
		if err != nil {
			s.writeErr(w, http.StatusBadRequest, fmt.Sprintf("device %q not found", name))
			return 0, false
		}
		return dev.ID, true
	}
	added, removed := 0, 0
	for _, name := range req.Add {
		devID, ok := resolve(name)
		if !ok {
			return
		}
		if err := s.Store.AddGroupMember(r.Context(), id, devID); err != nil {
			s.writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		added++
	}
	for _, name := range req.Remove {
		devID, ok := resolve(name)
		if !ok {
			return
		}
		if _, err := s.Store.RemoveGroupMember(r.Context(), id, devID); err != nil {
			s.writeErr(w, http.StatusInternalServerError, "storage error")
			return
		}
		removed++
	}
	s.audit(r, "group.members", 0, fmt.Sprintf(`{"group_id":%d,"added":%d,"removed":%d}`, id, added, removed))
	s.writeJSON(w, http.StatusOK, map[string]any{"added": added, "removed": removed})
}

// listTokens returns API token metadata — names, scopes, expiry, last use;
// never hashes or secrets.
func (s *Server) listTokens(w http.ResponseWriter, r *http.Request) {
	tokens, err := s.Store.ListTokens(r.Context())
	if err != nil {
		s.writeErr(w, http.StatusInternalServerError, "storage error")
		return
	}
	s.writeJSON(w, http.StatusOK, tokens)
}

// revokeToken deletes a token by name. Minting stays CLI-only; revocation
// over the API lets a compromised token be killed from anywhere.
func (s *Server) revokeToken(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")
	if name == "" {
		s.writeErr(w, http.StatusBadRequest, "missing token name")
		return
	}
	if err := s.Store.DeleteToken(r.Context(), name); err != nil {
		s.writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	s.audit(r, "token.revoke", 0, fmt.Sprintf(`{"name":%q}`, name))
	s.writeJSON(w, http.StatusOK, map[string]any{"revoked": name})
}
