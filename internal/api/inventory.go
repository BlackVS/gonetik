package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/robfig/cron/v3"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/fleet"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/BlackVS/gonetik/deps/gosec2fa/intents"
)

// getDevice returns one device's inventory row.
func (s *Server) getDevice(w http.ResponseWriter, r *http.Request) {
	id, ok := s.pathID(w, r)
	if !ok {
		return
	}
	dev, err := s.Store.GetDevice(r.Context(), id)
	if err != nil {
		s.writeErr(w, http.StatusNotFound, "device not found")
		return
	}
	s.writeJSON(w, http.StatusOK, dev)
}

// createDevice registers a device, optionally creating its credential —
// the REST face of the CLI's `device add`, backed by the same fleet.AddDevice.
func (s *Server) createDevice(w http.ResponseWriter, r *http.Request) {
	if s.Engine == nil {
		s.writeErr(w, http.StatusServiceUnavailable, "engine not running")
		return
	}
	var req struct {
		Name           string   `json:"name"`
		Address        string   `json:"address"`
		Port           int      `json:"port"`
		Tags           []string `json:"tags"`
		CredentialID   int64    `json:"credential_id"`
		CredentialName string   `json:"credential_name"`
		Username       string   `json:"username"`
		Password       string   `json:"password"`
		KeyPEM         string   `json:"key_pem"`
		KeyPassphrase  string   `json:"key_passphrase"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Name == "" || req.Address == "" {
		s.writeErr(w, http.StatusBadRequest, "name and address are required")
		return
	}
	if req.Username != "" && req.Password == "" && req.KeyPEM == "" {
		s.writeErr(w, http.StatusBadRequest, "username requires a password or key_pem")
		return
	}
	devID, credID, err := fleet.AddDevice(r.Context(), s.Store, s.Engine.Box, fleet.AddDeviceParams{
		Name: req.Name, Address: req.Address, Port: req.Port, Tags: req.Tags,
		CredentialID:   req.CredentialID,
		CredentialName: req.CredentialName,
		Credential: fleet.CredentialSpec{
			Username: req.Username, Password: req.Password,
			KeyPEM: req.KeyPEM, KeyPass: req.KeyPassphrase,
		},
	})
	if err != nil {
		s.writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, "device.add", devID, fmt.Sprintf(`{"name":%q,"address":%q}`, req.Name, req.Address))
	s.writeJSON(w, http.StatusCreated, map[string]any{"id": devID, "credential_id": credID})
}

// patchDevice updates a device's address/port and/or tags — the REST face of
// `device set-address` and `device set-tags`.
func (s *Server) patchDevice(w http.ResponseWriter, r *http.Request) {
	id, ok := s.pathID(w, r)
	if !ok {
		return
	}
	dev, err := s.Store.GetDevice(r.Context(), id)
	if err != nil {
		s.writeErr(w, http.StatusNotFound, "device not found")
		return
	}
	var req struct {
		Address *string   `json:"address"`
		Port    *int      `json:"port"`
		Tags    *[]string `json:"tags"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Address == nil && req.Port == nil && req.Tags == nil {
		s.writeErr(w, http.StatusBadRequest, "nothing to update: pass address, port, and/or tags")
		return
	}
	if req.Address != nil || req.Port != nil {
		addr := dev.Address
		port := dev.Port
		if req.Address != nil {
			if *req.Address == "" {
				s.writeErr(w, http.StatusBadRequest, "address cannot be empty")
				return
			}
			addr = *req.Address
		}
		if req.Port != nil {
			if *req.Port <= 0 || *req.Port > 65535 {
				s.writeErr(w, http.StatusBadRequest, "invalid port")
				return
			}
			port = *req.Port
		}
		// The pinned host key intentionally carries over — same device, new
		// address (see `device set-address`); a different device at the new
		// address hard-fails the pin check.
		if err := s.Store.SetDeviceAddress(r.Context(), id, addr, port); err != nil {
			s.writeErr(w, http.StatusInternalServerError, "storage error")
			return
		}
	}
	if req.Tags != nil {
		if err := s.Store.SetDeviceTags(r.Context(), id, *req.Tags); err != nil {
			s.writeErr(w, http.StatusInternalServerError, "storage error")
			return
		}
	}
	s.audit(r, "device.update", id, fmt.Sprintf(`{"name":%q}`, dev.Name))
	updated, err := s.Store.GetDevice(r.Context(), id)
	if err != nil {
		s.writeErr(w, http.StatusInternalServerError, "storage error")
		return
	}
	s.writeJSON(w, http.StatusOK, updated)
}

// checkDevice connects to the device and refreshes its stored facts — the
// REST face of `device check`.
func (s *Server) checkDevice(w http.ResponseWriter, r *http.Request) {
	id, ok := s.pathID(w, r)
	if !ok {
		return
	}
	if s.Engine == nil {
		s.writeErr(w, http.StatusServiceUnavailable, "engine not running")
		return
	}
	dev, err := s.Store.GetDevice(r.Context(), id)
	if err != nil {
		s.writeErr(w, http.StatusNotFound, "device not found")
		return
	}
	facts, err := s.Engine.RefreshFacts(r.Context(), dev)
	if err != nil {
		s.writeEngineErr(w, err, http.StatusBadRequest)
		return
	}
	body := map[string]any{
		"identity": facts.Identity, "os_version": facts.OSVersion, "board": facts.Board,
		"arch": facts.Arch, "serial": facts.Serial, "uptime": facts.Uptime.String(),
	}
	// device-mode is in no config export, so a check is the only place it can
	// reach an API client — and a FLAGGED device is the one thing a caller
	// must not have to run the CLI to find out. Omitted entirely when the read
	// failed: a missing key is unknown, and a `flagged: false` we did not read
	// would be the one verdict never to invent.
	if facts.Mode.Known {
		body["device_mode"] = map[string]any{
			"mode": facts.Mode.Mode, "flagged": facts.Mode.Flagged,
			"flagging_enabled": facts.Mode.FlaggingEnabled,
		}
	}
	s.writeJSON(w, http.StatusOK, body)
}

// trustHostKey forgets a device's pinned SSH host key so the next connect
// re-pins (TOFU) — the REST face of `device trust-hostkey`.
func (s *Server) trustHostKey(w http.ResponseWriter, r *http.Request) {
	id, ok := s.pathID(w, r)
	if !ok {
		return
	}
	dev, err := s.Store.GetDevice(r.Context(), id)
	if err != nil {
		s.writeErr(w, http.StatusNotFound, "device not found")
		return
	}
	if err := s.Store.UnpinHostKey(r.Context(), id); err != nil {
		s.writeErr(w, http.StatusInternalServerError, "storage error")
		return
	}
	s.audit(r, "device.trust-hostkey", id, fmt.Sprintf(`{"name":%q}`, dev.Name))
	s.writeJSON(w, http.StatusOK, map[string]any{"unpinned": true})
}

// listCredentials returns credential metadata — never secret material.
func (s *Server) listCredentials(w http.ResponseWriter, r *http.Request) {
	creds, err := s.Store.ListCredentials(r.Context())
	if err != nil {
		s.writeErr(w, http.StatusInternalServerError, "storage error")
		return
	}
	s.writeJSON(w, http.StatusOK, creds)
}

func (s *Server) createCredential(w http.ResponseWriter, r *http.Request) {
	if s.Engine == nil || s.Engine.Box == nil {
		s.writeErr(w, http.StatusServiceUnavailable, "secret store not available")
		return
	}
	var req struct {
		Name          string `json:"name"`
		Username      string `json:"username"`
		Password      string `json:"password"`
		KeyPEM        string `json:"key_pem"`
		KeyPassphrase string `json:"key_passphrase"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Name == "" || req.Username == "" {
		s.writeErr(w, http.StatusBadRequest, "name and username are required")
		return
	}
	id, err := fleet.CreateCredential(r.Context(), s.Store, s.Engine.Box, req.Name, fleet.CredentialSpec{
		Username: req.Username, Password: req.Password, KeyPEM: req.KeyPEM, KeyPass: req.KeyPassphrase,
	})
	if err != nil {
		s.writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, "credential.create", 0, fmt.Sprintf(`{"credential_id":%d,"name":%q}`, id, req.Name))
	s.writeJSON(w, http.StatusCreated, map[string]any{"credential_id": id})
}

// patchCredential rotates a credential's secret and/or changes its username.
func (s *Server) patchCredential(w http.ResponseWriter, r *http.Request) {
	if s.Engine == nil || s.Engine.Box == nil {
		s.writeErr(w, http.StatusServiceUnavailable, "secret store not available")
		return
	}
	id, ok := s.pathID(w, r)
	if !ok {
		return
	}
	var req struct {
		Username      string `json:"username"`
		Password      string `json:"password"`
		KeyPEM        string `json:"key_pem"`
		KeyPassphrase string `json:"key_passphrase"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	switch {
	case req.Password != "" || req.KeyPEM != "":
		// Secret rotate (with optional username change in the same call).
		err := fleet.UpdateCredentialSecret(r.Context(), s.Store, s.Engine.Box, id, fleet.CredentialSpec{
			Username: req.Username, Password: req.Password, KeyPEM: req.KeyPEM, KeyPass: req.KeyPassphrase,
		})
		if err != nil {
			s.writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	case req.Username != "":
		if err := s.Store.UpdateCredential(r.Context(), id, req.Username, nil); err != nil {
			s.writeErr(w, http.StatusInternalServerError, "storage error")
			return
		}
	default:
		s.writeErr(w, http.StatusBadRequest, "nothing to update: pass a new password/key_pem and/or username")
		return
	}
	s.audit(r, "credential.update", 0, fmt.Sprintf(`{"credential_id":%d}`, id))
	s.writeJSON(w, http.StatusOK, map[string]any{"credential_id": id})
}

func (s *Server) deleteCredential(w http.ResponseWriter, r *http.Request) {
	id, ok := s.pathID(w, r)
	if !ok {
		return
	}
	n, err := s.Store.DevicesUsingCredential(r.Context(), id)
	if err != nil {
		s.writeErr(w, http.StatusInternalServerError, "storage error")
		return
	}
	if n > 0 {
		s.writeErr(w, http.StatusConflict, fmt.Sprintf("credential is used by %d device(s); reassign them first", n))
		return
	}
	if err := s.Store.DeleteCredential(r.Context(), id); err != nil {
		s.writeErr(w, http.StatusInternalServerError, "storage error")
		return
	}
	s.audit(r, "credential.delete", 0, fmt.Sprintf(`{"credential_id":%d}`, id))
	s.writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

// createToken mints an API token; the secret appears in this response and
// never again (only its hash is stored) — the REST face of `token create`.
func (s *Server) createToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name    string   `json:"name"`
		Scopes  []string `json:"scopes"`
		Expires string   `json:"expires"` // Go duration, e.g. "720h"; empty = never
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Name == "" {
		s.writeErr(w, http.StatusBadRequest, "name is required")
		return
	}
	if len(req.Scopes) == 0 {
		req.Scopes = []string{"read"}
	}
	var expiresAt *time.Time
	if req.Expires != "" {
		d, err := time.ParseDuration(req.Expires)
		if err != nil || d <= 0 {
			s.writeErr(w, http.StatusBadRequest, "invalid expires (use a positive duration, e.g. 720h)")
			return
		}
		t := time.Now().Add(d)
		expiresAt = &t
	}
	tok := MintToken()
	if err := s.Store.CreateToken(r.Context(), req.Name, HashToken(tok), req.Scopes, expiresAt); err != nil {
		s.writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, "token.create", 0, fmt.Sprintf(`{"name":%q,"scopes":%q}`, req.Name, req.Scopes))
	s.writeJSON(w, http.StatusCreated, map[string]any{"name": req.Name, "token": tok})
}

// listJobDefs returns the scheduled job definitions.
func (s *Server) listJobDefs(w http.ResponseWriter, r *http.Request) {
	defs, err := s.Store.ListJobDefs(r.Context())
	if err != nil {
		s.writeErr(w, http.StatusInternalServerError, "storage error")
		return
	}
	s.writeJSON(w, http.StatusOK, defs)
}

// createJobDef creates a scheduled job — the REST face of `job add`. A
// running daemon picks it up within a minute.
func (s *Server) createJobDef(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name    string            `json:"name"`
		Kind    string            `json:"kind"`
		Cron    string            `json:"cron"`
		Targets targetsSpec       `json:"targets"`
		Params  map[string]string `json:"params"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if !s.needJobCapability(w, domain.JobKind(req.Kind)) {
		return
	}
	if req.Name == "" || req.Cron == "" {
		s.writeErr(w, http.StatusBadRequest, "name and cron are required")
		return
	}
	// params is free-form, but one of its keys reaches a router: update_check
	// writes params["channel"] with `/system/package/update/set` on EVERY tick,
	// so an unrecognised value here is re-applied nightly rather than once.
	if s.badChain(w, req.Params["channel"]) {
		return
	}
	switch domain.JobKind(req.Kind) {
	case domain.JobConfigBackup, domain.JobBinaryBackup, domain.JobUpdateCheck, domain.JobFacts, domain.JobSecurityCheck:
	default:
		s.writeErr(w, http.StatusBadRequest,
			fmt.Sprintf("unknown job kind %q (config_backup | binary_backup | update_check | facts | security_check)", req.Kind))
		return
	}
	if _, err := cron.ParseStandard(req.Cron); err != nil {
		s.writeErr(w, http.StatusBadRequest, fmt.Sprintf("invalid cron expression %q: %v", req.Cron, err))
		return
	}
	sel, err := s.resolveSelector(r, req.Targets)
	if err != nil {
		s.writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Params == nil {
		req.Params = map[string]string{}
	}
	id, err := s.Store.CreateJobDef(r.Context(), domain.JobDefinition{
		Name: req.Name, Kind: domain.JobKind(req.Kind), CronExpr: req.Cron,
		Targets: sel, Params: req.Params, Enabled: true,
	})
	if err != nil {
		s.writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, "job.add", 0, fmt.Sprintf(`{"job_id":%d,"name":%q,"kind":%q,"cron":%q}`, id, req.Name, req.Kind, req.Cron))
	s.writeJSON(w, http.StatusCreated, map[string]any{"job_id": id})
}

// patchJobDef enables or disables a job definition.
func (s *Server) patchJobDef(w http.ResponseWriter, r *http.Request) {
	id, ok := s.pathID(w, r)
	if !ok {
		return
	}
	def, err := s.Store.JobDefByID(r.Context(), id)
	if err != nil {
		s.writeErr(w, http.StatusNotFound, "job definition not found")
		return
	}
	if !s.needJobCapability(w, def.Kind) {
		return
	}
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Enabled == nil {
		s.writeErr(w, http.StatusBadRequest, "nothing to update: pass enabled")
		return
	}
	if err := s.Store.SetJobDefEnabled(r.Context(), id, *req.Enabled); err != nil {
		if def.Kind == domain.JobDNSForwarders && errors.Is(err, sqlite.ErrJobEditConflict) {
			s.writeErr(w, http.StatusConflict, "DNS schedule changed. Refresh Jobs. If approval expired, delete the old schedule and create a new one on the router DNS tab.")
			return
		}
		if errors.Is(err, sqlite.ErrReportControls) {
			s.writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		s.writeErr(w, http.StatusInternalServerError, "storage error")
		return
	}
	action := "job.disable"
	if *req.Enabled {
		action = "job.enable"
	}
	s.audit(r, action, 0, fmt.Sprintf(`{"job_id":%d}`, id))
	s.writeJSON(w, http.StatusOK, map[string]any{"job_id": id, "enabled": *req.Enabled})
}

// job deletion is a two-step confirm, matching the CLI's --confirm gate: it
// silently ends a schedule the operator may be relying on.
var jobDeleteIntents = intents.NewStore[pendingJobDelete](confirmTTL)

type pendingJobDelete struct {
	JobID int64
}

func (s *Server) deleteJobDef(w http.ResponseWriter, r *http.Request) {
	id, ok := s.pathID(w, r)
	if !ok {
		return
	}
	def, err := s.Store.JobDefByID(r.Context(), id)
	if err != nil {
		s.writeErr(w, http.StatusNotFound, "job definition not found")
		return
	}
	if !s.needJobCapability(w, def.Kind) {
		return
	}
	var req struct {
		Intent string `json:"intent"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		s.writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.Intent == "" {
		intent := jobDeleteIntents.Mint(pendingJobDelete{JobID: id})
		s.writeJSON(w, http.StatusOK, map[string]any{
			"intent":  intent,
			"job":     def.Name,
			"warning": "deleting removes the schedule permanently (run history is kept); DELETE again with this intent to proceed",
		})
		return
	}
	p, found := jobDeleteIntents.Consume(req.Intent)
	if !found || p.JobID != id {
		s.writeErr(w, http.StatusBadRequest, "invalid or expired intent")
		return
	}
	if err := s.Store.DeleteJobDef(r.Context(), id); err != nil {
		s.writeErr(w, http.StatusInternalServerError, "storage error")
		return
	}
	s.audit(r, "job.delete", 0, fmt.Sprintf(`{"job_id":%d,"name":%q}`, id, def.Name))
	s.writeJSON(w, http.StatusOK, map[string]any{"deleted": def.Name})
}
