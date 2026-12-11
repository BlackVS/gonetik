//go:build !gonetik_home && !gonetik_pro

package api

import (
	"github.com/BlackVS/gonetik/internal/capability"
	"net/http"
)

func (s *Server) listChanges(w http.ResponseWriter, r *http.Request) {
	s.writeJSON(w, http.StatusForbidden, (capability.Set{}).Require(capability.Changes))
}
func (s *Server) previewChange(w http.ResponseWriter, r *http.Request) {
	s.writeJSON(w, http.StatusForbidden, (capability.Set{}).Require(capability.Changes))
}
func (s *Server) wgAnalyze(w http.ResponseWriter, r *http.Request) {
	s.writeJSON(w, http.StatusForbidden, (capability.Set{}).Require(capability.WireGuard))
}
func (s *Server) wgListPeers(w http.ResponseWriter, r *http.Request) {
	s.writeJSON(w, http.StatusForbidden, (capability.Set{}).Require(capability.WireGuard))
}
func (s *Server) getChange(w http.ResponseWriter, r *http.Request) {
	s.writeJSON(w, http.StatusForbidden, (capability.Set{}).Require(capability.Changes))
}
func (s *Server) createChange(w http.ResponseWriter, r *http.Request) {
	s.writeJSON(w, http.StatusForbidden, (capability.Set{}).Require(capability.Changes))
}
func (s *Server) applyChange(w http.ResponseWriter, r *http.Request) {
	s.writeJSON(w, http.StatusForbidden, (capability.Set{}).Require(capability.Changes))
}
func (s *Server) rollbackChange(w http.ResponseWriter, r *http.Request) {
	s.writeJSON(w, http.StatusForbidden, (capability.Set{}).Require(capability.Changes))
}
func (s *Server) wgAddPeer(w http.ResponseWriter, r *http.Request) {
	s.writeJSON(w, http.StatusForbidden, (capability.Set{}).Require(capability.WireGuard))
}
func (s *Server) wgRemovePeer(w http.ResponseWriter, r *http.Request) {
	s.writeJSON(w, http.StatusForbidden, (capability.Set{}).Require(capability.WireGuard))
}
func (s *Server) wgSetPeerDisabled(w http.ResponseWriter, r *http.Request) {
	s.writeJSON(w, http.StatusForbidden, (capability.Set{}).Require(capability.WireGuard))
}
