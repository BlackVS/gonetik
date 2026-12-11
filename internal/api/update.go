package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/jobs"
	"github.com/BlackVS/gonetik/deps/gosec2fa/intents"
)

// detachedContext returns the context for work that must outlive the HTTP
// request that started it (a campaign run is minutes-to-hours long): the
// server's background context, alive across requests and cancelled only on
// shutdown, so a graceful stop can signal the campaign to freeze at a safe
// point. Falls back to Background for a Server used without Run (tests
// driving Handler directly).
func (s *Server) detachedContext() context.Context {
	if s.bgCtx != nil {
		return s.bgCtx
	}
	return context.Background()
}

// runDetached is the web UI's handle on the same background machinery: fn
// runs on the server-lifetime context, tracked so shutdown waits for it.
func (s *Server) runDetached(name string, fn func(ctx context.Context)) {
	s.bg.Go(func() {
		s.Logger.Info("background work started", "name", name)
		fn(s.detachedContext())
	})
}

// badChain reports a release chain this API will not write, having said so on
// the response.
//
// A chain is not a query parameter: gonetik writes it with
// `/system/package/update/set channel=...` and the router KEEPS it. An
// unrecognised value is therefore not a failed request but a device left
// pointing at a chain that does not exist, which the next unpinned campaign
// reads back as the device's own configured choice.
func (s *Server) badChain(w http.ResponseWriter, chain string) bool {
	if chain == "" || domain.KnownChain(chain) {
		return false
	}
	s.writeErr(w, http.StatusBadRequest,
		fmt.Sprintf("unknown release chain %q: want %s", chain, domain.ChainChoices()))
	return true
}

func (s *Server) updateCheck(w http.ResponseWriter, r *http.Request) {
	id, ok := s.pathID(w, r)
	if !ok {
		return
	}
	channel := r.URL.Query().Get("channel")
	if s.badChain(w, channel) {
		return
	}
	// This route is read-scoped, and a check with no chain really is a read.
	// Naming one is not: it runs `/system/package/update/set channel=...` and
	// the router KEEPS it, which is a persistent device change and belongs with
	// every other one behind admin. Refuse rather than widen the route's scope,
	// so a read token can still check.
	if channel != "" {
		scopes, _ := r.Context().Value(scopesKey).([]string)
		if !hasScope(scopes, "admin") {
			s.writeErr(w, http.StatusForbidden,
				"switching a device's release chain writes to the router and persists; it needs the "+
					"\"admin\" scope. Omit `channel` to check the chain the device is already on.")
			return
		}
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
	status, err := s.Engine.CheckDevice(r.Context(), dev, channel)
	if err != nil {
		s.writeEngineErr(w, err, http.StatusBadGateway)
		return
	}
	s.writeJSON(w, http.StatusOK, status)
}

func (s *Server) compliance(w http.ResponseWriter, r *http.Request) {
	if s.Engine == nil {
		s.writeErr(w, http.StatusServiceUnavailable, "engine not running")
		return
	}
	rep, err := s.Engine.Compliance(r.Context(), r.URL.Query().Get("target"))
	if errors.Is(err, jobs.ErrBadInput) {
		s.writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err != nil {
		s.writeErr(w, http.StatusInternalServerError, "storage error")
		return
	}
	s.writeJSON(w, http.StatusOK, rep)
}

func (s *Server) listCampaigns(w http.ResponseWriter, r *http.Request) {
	limit, offset, ok := s.pageParams(w, r)
	if !ok {
		return
	}
	camps, total, err := s.Store.ListCampaignsPage(r.Context(), limit, offset)
	if err != nil {
		s.writeErr(w, http.StatusInternalServerError, "storage error")
		return
	}
	s.writePage(w, total, camps)
}

// getCampaign returns one campaign with its per-device wave progress — the
// REST face of `update campaign status`.
func (s *Server) getCampaign(w http.ResponseWriter, r *http.Request) {
	id, ok := s.pathID(w, r)
	if !ok {
		return
	}
	camp, err := s.Store.GetCampaign(r.Context(), id)
	if err != nil {
		s.writeErr(w, http.StatusNotFound, "campaign not found")
		return
	}
	devices, err := s.Store.CampaignDevices(r.Context(), id)
	if err != nil {
		s.writeErr(w, http.StatusInternalServerError, "storage error")
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"campaign": camp, "devices": devices})
}

// single-device updates are a two-step confirm: the mint step runs a live
// update check so the operator confirms a concrete "installed -> target".
var deviceUpdateIntents = intents.NewStore[pendingDeviceUpdate](confirmTTL)

type pendingDeviceUpdate struct {
	DeviceID int64
	Target   string
	Channel  string
	Firmware bool
}

// deviceUpdate upgrades one device now, implemented as a one-device campaign
// so it inherits the full safety pipeline (pre-update backup, version verify,
// optional firmware second-reboot, freeze on failure) — the GUI's "update
// now" and a scriptable single-device upgrade.
func (s *Server) deviceUpdate(w http.ResponseWriter, r *http.Request) {
	id, ok := s.pathID(w, r)
	if !ok {
		return
	}
	var req struct {
		Intent          string `json:"intent"`
		Channel         string `json:"channel"`
		UpgradeFirmware bool   `json:"upgrade_firmware"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		s.writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if s.badChain(w, req.Channel) {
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
	if req.Intent == "" {
		status, err := s.Engine.CheckDevice(r.Context(), dev, req.Channel)
		if err != nil {
			s.writeEngineErr(w, err, http.StatusBadGateway)
			return
		}
		if !status.Available || status.Latest == "" {
			s.writeErr(w, http.StatusBadRequest,
				fmt.Sprintf("%s is already up to date (RouterOS %s, channel %s)", dev.Name, status.Installed, status.Channel))
			return
		}
		intent := deviceUpdateIntents.Mint(pendingDeviceUpdate{
			DeviceID: id, Target: status.Latest, Channel: status.Channel, Firmware: req.UpgradeFirmware,
		})
		s.writeJSON(w, http.StatusOK, map[string]any{
			"intent":           intent,
			"device":           dev.Name,
			"installed":        status.Installed,
			"target":           status.Latest,
			"channel":          status.Channel,
			"firmware_current": status.FirmwareCurrent,
			"firmware_upgrade": status.FirmwareUpgrade,
			"upgrade_firmware": req.UpgradeFirmware,
			"warning":          "updating REBOOTS the device (a pre-update backup is taken first); POST again with this intent within 10 minutes",
		})
		return
	}

	p, found := deviceUpdateIntents.Consume(req.Intent)
	if !found || p.DeviceID != id {
		s.writeErr(w, http.StatusBadRequest, "invalid or expired intent")
		return
	}
	campID, err := s.Engine.PlanCampaign(r.Context(), domain.UpdateCampaign{
		Name:          fmt.Sprintf("update-%s-%s", dev.Name, p.Target),
		TargetVersion: p.Target, Channel: p.Channel, UpgradeFirmware: p.Firmware, BatchSize: 1,
	}, domain.TargetSelector{Devices: []int64{id}})
	if err != nil {
		s.writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, "device.update", id, fmt.Sprintf(`{"campaign_id":%d,"target":%q,"firmware":%t}`, campID, p.Target, p.Firmware))
	s.bg.Go(func() {
		if err := s.Engine.RunCampaign(s.detachedContext(), campID); err != nil {
			s.Logger.Warn("device update ended", "device", dev.Name, "campaign", campID, "error", err)
		}
	})
	s.writeJSON(w, http.StatusAccepted, map[string]any{
		"campaign_id": campID, "device": dev.Name, "target": p.Target, "state": "running",
	})
}

// createCampaign authors a staged update campaign remotely. Creation only
// plans waves — nothing touches a device until the run/resume gates.
func (s *Server) createCampaign(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name            string      `json:"name"`
		TargetVersion   string      `json:"target_version"`
		Channel         string      `json:"channel"`
		CanaryGroup     string      `json:"canary_group"`
		SoakMinutes     int         `json:"soak_minutes"`
		BatchSize       int         `json:"batch_size"`
		UpgradeFirmware bool        `json:"upgrade_firmware"`
		Targets         targetsSpec `json:"targets"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Name == "" || req.TargetVersion == "" {
		s.writeErr(w, http.StatusBadRequest, "name and target_version are required")
		return
	}
	if s.badChain(w, req.Channel) {
		return
	}
	// Validation is done; anything past here needs the engine, and a request
	// that can only end in 503 must not do store I/O first and then answer 400
	// about its payload.
	if s.Engine == nil {
		s.writeErr(w, http.StatusServiceUnavailable, "engine not running")
		return
	}
	var canaryID int64
	if req.CanaryGroup != "" {
		id, err := s.Store.GroupByName(r.Context(), req.CanaryGroup)
		if err != nil {
			s.writeErr(w, http.StatusInternalServerError, "storage error")
			return
		}
		if id == 0 {
			s.writeErr(w, http.StatusBadRequest, fmt.Sprintf("device group %q not found", req.CanaryGroup))
			return
		}
		canaryID = id
	}
	sel, err := s.resolveSelector(r, req.Targets)
	if err != nil {
		s.writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	id, err := s.Engine.PlanCampaign(r.Context(), domain.UpdateCampaign{
		Name: req.Name, TargetVersion: req.TargetVersion, Channel: req.Channel,
		CanaryGroupID: canaryID, SoakMinutes: req.SoakMinutes, BatchSize: req.BatchSize,
		UpgradeFirmware: req.UpgradeFirmware,
	}, sel)
	if err != nil {
		s.writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, "campaign.create", 0, fmt.Sprintf(`{"campaign_id":%d,"name":%q,"target":%q}`, id, req.Name, req.TargetVersion))
	s.writeJSON(w, http.StatusCreated, map[string]any{"campaign_id": id})
}

// runCampaign starts a planned campaign asynchronously (it can take a long
// time — canary, soak, waves — so the request returns immediately and the
// caller polls GET /campaigns for state).
func (s *Server) runCampaign(w http.ResponseWriter, r *http.Request) {
	id, ok := s.pathID(w, r)
	if !ok {
		return
	}
	if s.Engine == nil {
		s.writeErr(w, http.StatusServiceUnavailable, "engine not running")
		return
	}
	camp, err := s.Store.GetCampaign(r.Context(), id)
	if err != nil {
		s.writeErr(w, http.StatusNotFound, "campaign not found")
		return
	}
	s.audit(r, "campaign.run", 0, fmt.Sprintf(`{"campaign_id":%d}`, id))
	s.bg.Go(func() {
		if err := s.Engine.RunCampaign(s.detachedContext(), camp.ID); err != nil {
			s.Logger.Warn("campaign run ended", "campaign", camp.ID, "error", err)
		}
	})
	s.writeJSON(w, http.StatusAccepted, map[string]any{"campaign_id": id, "state": "running"})
}

// abortCampaign stops a campaign. No two-step intent: aborting stops work
// rather than starting it, so it must not be slowed down by a confirm
// round-trip. A running campaign stops between devices, never mid-install.
func (s *Server) abortCampaign(w http.ResponseWriter, r *http.Request) {
	id, ok := s.pathID(w, r)
	if !ok {
		return
	}
	if s.Engine == nil {
		s.writeErr(w, http.StatusServiceUnavailable, "engine not running")
		return
	}
	if err := s.Engine.AbortCampaign(r.Context(), id); err != nil {
		s.writeEngineErr(w, err, http.StatusBadRequest)
		return
	}
	s.audit(r, "campaign.abort", 0, fmt.Sprintf(`{"campaign_id":%d}`, id))
	s.writeJSON(w, http.StatusOK, map[string]any{"campaign_id": id, "state": "aborted"})
}

// resumeIntents holds pending resume confirmations: resuming reboots devices,
// so like restore it takes a two-step confirm.
var resumeIntents = intents.NewStore[pendingResume](confirmTTL)

type pendingResume struct {
	CampaignID int64
}

// resumeCampaign implements the two-step confirm: POST without an intent
// mints one; POST with {"intent":"..."} starts the resume asynchronously
// (like runCampaign, the caller polls GET /campaigns for state).
func (s *Server) resumeCampaign(w http.ResponseWriter, r *http.Request) {
	id, ok := s.pathID(w, r)
	if !ok {
		return
	}
	if s.Engine == nil {
		s.writeErr(w, http.StatusServiceUnavailable, "engine not running")
		return
	}
	camp, err := s.Store.GetCampaign(r.Context(), id)
	if err != nil {
		s.writeErr(w, http.StatusNotFound, "campaign not found")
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
		if camp.State != domain.CampaignPaused && camp.State != domain.CampaignAwaitingReboot {
			s.writeErr(w, http.StatusBadRequest, fmt.Sprintf("campaign is %s; only a paused or awaiting-reboot campaign can be resumed", camp.State))
			return
		}
		intent := resumeIntents.Mint(pendingResume{CampaignID: id})
		warning := "resuming retries failed devices and continues the rollout (reboots devices); POST again with this intent within 10 minutes"
		if camp.State == domain.CampaignAwaitingReboot {
			warning = "verify the recorded OS and firmware after the administrator reboot; staged devices are not installed or rebooted again. Remaining devices may update and reboot. POST again with this intent within 10 minutes"
		}
		s.writeJSON(w, http.StatusOK, map[string]any{
			"intent":      intent,
			"campaign_id": id,
			"warning":     warning,
		})
		return
	}

	p, found := resumeIntents.Consume(req.Intent)
	if !found || p.CampaignID != id {
		s.writeErr(w, http.StatusBadRequest, "invalid or expired intent")
		return
	}
	s.audit(r, "campaign.resume", 0, fmt.Sprintf(`{"campaign_id":%d}`, id))
	s.bg.Go(func() {
		if err := s.Engine.ResumeCampaign(s.detachedContext(), id); err != nil {
			s.Logger.Warn("campaign resume ended", "campaign", id, "error", err)
		}
	})
	s.writeJSON(w, http.StatusAccepted, map[string]any{"campaign_id": id, "state": "resuming"})
}
