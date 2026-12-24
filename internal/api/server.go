// Package api is Gonetik's HTTP interface: TLS-only, bearer-token
// authenticated, consumed by the CLI, the TUI, and remote MCP clients.
package api

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/BlackVS/gonetik/internal/capability"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"github.com/BlackVS/gonetik/internal/authflow"
	"github.com/BlackVS/gonetik/deps/gosec2fa/ratelimit"

	"github.com/BlackVS/gonetik/internal/authtoken"
	"github.com/BlackVS/gonetik/internal/configaudit"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/jobs"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/snapshot"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/BlackVS/gonetik/internal/webui"
	"github.com/BlackVS/gonetik/deps/gosec2fa/intents"
)

// Only the Pro composition registers this integration.
var registerEventQuery func(*Server, chi.Router)
var agentRole func(*Server, *http.Request, string) (string, string)

// Server carries the API's dependencies.
type Server struct {
	serverLeaf []byte
	Store      *sqlite.Store
	Engine     *jobs.Engine // nil in tests that only exercise reads
	Logger     *slog.Logger
	// Version identifies the running build (stamped in main via ldflags);
	// served by GET /version.
	Version VersionInfo

	// Box seals user second-factor secrets. Normally the engine's box; this
	// field is the fallback for setups without an engine (and for tests).
	Box *secret.Box
	// Require2FA is auth.require_2fa: off|admins|all. It governs user
	// accounts only — API tokens are unaffected by design.
	Require2FA string
	// ExternalURL is api.external_url: the passkey rpID/origin source.
	ExternalURL        string
	HostExternalURL    string
	ExternalURLManaged bool
	// InstanceBackup is instance_backup.*: where the UI reads the whole-service
	// backup's status, and how old a success may be. The server never writes there.
	InstanceBackup webui.InstanceBackupInfo
	// Listen mirrors api.listen; only used to derive the default passkey
	// origin when ExternalURL is unset.
	Listen string
	// Now is the clock for TOTP verification; nil means time.Now.
	Now func() time.Time

	// bg tracks long-running work started from a request handler (e.g. a
	// campaign run) that must keep going after that request returns. Run
	// waits on it before returning, so the process doesn't exit — and tear
	// down the store — out from under a campaign that's still mutating
	// devices.
	bg sync.WaitGroup
	// bgCtx is set by Run: the lifetime context for that background work,
	// cancelled on shutdown so a campaign can stop at a safe point instead of
	// holding the process hostage. nil when the Server is used without Run
	// (tests driving Handler directly); see detachedContext.
	bgCtx context.Context

	// Limiter throttles failed user logins; nil means the per-IP window
	// (loginWindow/loginBurst) built on first use. A field so tests can
	// inject a clock-controlled limiter. Token logins keep their own window
	// in sessionStore.
	Limiter ratelimit.FailureLimiter

	// sess holds browser sessions (see session.go); lazily created.
	sessMu sync.Mutex
	sess   *sessionStore

	// authFlow orchestrates user logins (password, second factors, forced
	// enrollment) and waManager the passkey ceremonies — both from the
	// shared gosec2fa module, built once on first use (twofactor.go).
	// Pending pre-2FA state lives inside the flow, never a cookie.
	flowMu    sync.Mutex
	authFlow  *authflow.Flow
	waManager authflow.PasskeyService
	// PasskeyFactory is nil in Community. Set once before serving.
	PasskeyFactory func(string, string, time.Duration, *sqlite.Store) (authflow.PasskeyService, error)
}

// Handler builds the routed HTTP handler.
func (s *Server) Handler() http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.Recoverer)
	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		s.writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	// The embedded web UI shares this listener (same origin — no CORS) and
	// this server's browser sessions.
	r.Get("/", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/ui/", http.StatusFound)
	})
	r.Mount("/ui", webui.Handler(webui.Config{
		Store: s.Store, Engine: s.Engine, Sessions: webSessions{s},
		Logger: s.Logger, Version: s.Version.Version, RunDetached: s.runDetached,
		Retention: s.retentionInfo(), Require2FA: s.Require2FA,
		ExternalURL: s.ExternalURL, HostExternalURL: s.HostExternalURL, ExternalURLManaged: s.ExternalURLManaged,
		InstanceBackup: s.InstanceBackup, ServerLeaf: s.serverLeaf,
	}))
	r.Route("/api/v1", func(r chi.Router) {
		// Session bootstrap: login IS the authentication (rate-limited),
		// logout only needs the cookie it deletes.
		r.Post("/login", s.login)
		r.Post("/logout", s.logout)
		if registerEventQuery != nil {
			registerEventQuery(s, r)
		}

		r.Group(func(r chi.Router) {
			r.Use(s.auth)

			// Read-only: listing, previewing, and analysis. Requires the
			// "read" scope (also satisfied by "admin").
			r.Group(func(r chi.Router) {
				r.Use(s.requireScope("read"))
				r.Get("/devices", s.listDevices)
				r.Get("/devices/{id}", s.getDevice)
				r.Get("/devices/{id}/snapshots", s.listSnapshots)
				r.Get("/devices/{id}/binary-backups", s.listBinaryBackups)
				r.Get("/devices/{id}/update-check", s.updateCheck)
				r.Get("/devices/{id}/config-audit", s.configAudit)
				r.Get("/devices/{id}/security", s.deviceSecurity)
				r.Get("/compliance", s.compliance)
				r.Get("/campaigns", s.listCampaigns)
				r.With(s.requireCapability(capability.Changes)).Get("/changes", s.listChanges)
				r.With(s.requireCapability(capability.Changes)).Post("/changes/{id}/preview", s.previewChange)
				r.With(s.requireCapability(capability.WireGuard)).Get("/devices/{id}/wg-analyze", s.wgAnalyze)
				r.With(s.requireCapability(capability.WireGuard)).Get("/devices/{id}/wg-peers", s.wgListPeers)
				r.Get("/devices/{id}/snapshot-diff", s.snapshotDiff)
				r.Get("/diff", s.crossDiff)
				r.Get("/snapshots/{id}", s.getSnapshot)
				r.Get("/campaigns/{id}", s.getCampaign)
				r.With(s.requireCapability(capability.Changes)).Get("/changes/{id}", s.getChange)
				r.Get("/dashboard", s.dashboard)
				r.Get("/version", s.getVersion)
				r.Get("/notification-channels", s.notificationChannels)
				r.Get("/notification-channels/{channel}", s.notificationChannels)
				r.Get("/events", s.eventStream)
				r.Get("/runs", s.listRuns)
				r.Get("/jobs", s.listJobDefs)
				r.Get("/groups", s.listGroups)
			})

			// Mutating/destructive: requires the "admin" scope. The audit log
			// lives here too — reading it reveals administrative activity.
			r.Group(func(r chi.Router) {
				r.Use(s.requireScope("admin"))
				r.Get("/audit", s.listAudit)
				r.Post("/devices", s.createDevice)
				r.Patch("/devices/{id}", s.patchDevice)
				r.Post("/devices/{id}/check", s.checkDevice)
				r.Post("/devices/{id}/trust-hostkey", s.trustHostKey)
				r.Get("/credentials", s.listCredentials)
				r.Post("/credentials", s.createCredential)
				r.Patch("/credentials/{id}", s.patchCredential)
				r.Delete("/credentials/{id}", s.deleteCredential)
				r.With(noAgentTokens).Post("/tokens", s.createToken)
				r.Post("/jobs", s.createJobDef)
				r.Patch("/jobs/{id}", s.patchJobDef)
				r.Delete("/jobs/{id}", s.deleteJobDef)
				r.Post("/devices/{id}/backup", s.enqueueBackup)
				r.Delete("/devices/{id}", s.removeDevice)
				r.Post("/devices/{id}/binary-backup", s.enqueueBinaryBackup)
				r.Post("/devices/{id}/restore", s.restore)
				r.With(s.requireCapability(capability.Changes)).Post("/changes", s.createChange)
				r.Post("/campaigns", s.createCampaign)
				r.Post("/groups", s.createGroup)
				r.Delete("/groups/{id}", s.deleteGroup)
				r.Put("/groups/{id}/members", s.updateGroupMembers)
				r.With(noAgentTokens).Get("/tokens", s.listTokens)
				r.With(noAgentTokens).Delete("/tokens/{name}", s.revokeToken)
				r.Post("/devices/{id}/update", s.deviceUpdate)
				r.Post("/campaigns/{id}/run", s.runCampaign)
				r.Post("/campaigns/{id}/abort", s.abortCampaign)
				r.Post("/campaigns/{id}/resume", s.resumeCampaign)
				r.With(s.requireCapability(capability.Changes)).Post("/changes/{id}/apply", s.applyChange)
				r.With(s.requireCapability(capability.Changes)).Post("/changes/{id}/rollback", s.rollbackChange)
				r.With(s.requireCapability(capability.WireGuard)).Post("/devices/{id}/wg-peers", s.wgAddPeer)
				r.With(s.requireCapability(capability.WireGuard)).Delete("/devices/{id}/wg-peers/{peerID}", s.wgRemovePeer)
				r.With(s.requireCapability(capability.WireGuard)).Patch("/devices/{id}/wg-peers/{peerID}", s.wgSetPeerDisabled)
			})
		})
	})
	return r
}

// Run serves until ctx is cancelled.
func (s *Server) Run(ctx context.Context, listen, certPath, keyPath string) error {
	// Background work started from handlers (campaign run/resume) derives
	// from bgCtx: it outlives the request that started it but not the server
	// — cancellation on shutdown signals a running campaign, which freezes
	// itself at a safe point (between devices, or mid-soak) into a resumable
	// paused state rather than blocking shutdown for its full duration.
	bgCtx, bgCancel := context.WithCancel(ctx)
	defer bgCancel()
	s.bgCtx = bgCtx

	pair, loadErr := tls.LoadX509KeyPair(certPath, keyPath)
	if loadErr != nil {
		return loadErr
	}
	s.serverLeaf = pair.Certificate[0]
	srv := &http.Server{
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{pair}},
		Addr:              listen,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	s.Logger.Info("api listening", "addr", "https://"+listen)
	err := serveWithStateLifetime(ctx, srv, func() error { return srv.ListenAndServeTLS("", "") })
	bgCancel()

	// Wait for in-flight background work to wind down (a signalled campaign
	// still has to finish the device it is on and flush its frozen state)
	// before the caller tears down the store out from under it. An operator
	// who needs the process gone immediately can send a second, harder
	// signal.
	s.Logger.Info("waiting for any in-flight background work to finish")
	s.bg.Wait()
	return err
}

// State users outlive request cancellation until handlers actually return.
func serveWithStateLifetime(ctx context.Context, srv *http.Server, serve func() error) error {
	requests, cancel := context.WithCancel(ctx)
	defer cancel()
	srv.BaseContext = func(net.Listener) context.Context { return requests }
	errors := make(chan error, 1)
	go func() { errors <- serve() }()
	var err error
	select {
	case err = <-errors:
	case <-ctx.Done():
	}
	cancel()
	if shutdownErr := srv.Shutdown(context.Background()); err == nil {
		err = shutdownErr
	}
	return err
}

type ctxKey string

const (
	actorKey  ctxKey = "actor"
	scopesKey ctxKey = "scopes"
)

// auth authenticates a request: a bearer token (API clients, CSRF-exempt —
// no ambient authority) or, absent one, a browser session cookie (which
// requires the CSRF header on mutating methods; see sessionAuth). Either way
// the actor name and scopes land on the request context.
func (s *Server) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if raw == "" || raw == r.Header.Get("Authorization") {
			actor, scopes, ok := s.sessionAuth(w, r)
			if !ok {
				return // sessionAuth wrote the response
			}
			ctx := context.WithValue(r.Context(), actorKey, actor)
			ctx = context.WithValue(ctx, scopesKey, scopes)
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}
		sum := sha256.Sum256([]byte(raw))
		digest := hex.EncodeToString(sum[:])
		name, scopes, err := s.Store.TokenByHash(r.Context(), digest)
		if err != nil && agentRole != nil && len(r.Header.Values("Authorization")) == 1 {
			if agent, role := agentRole(s, r, digest); agent != "" {
				name, scopes, err = "agent:"+agent, []string{role}, nil
				r = r.WithContext(context.WithValue(r.Context(), agentKey{}, true))
			}
		}
		if err != nil {
			s.writeErr(w, http.StatusUnauthorized, "invalid token")
			return
		}
		ctx := context.WithValue(r.Context(), actorKey, name)
		ctx = context.WithValue(ctx, scopesKey, scopes)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// requireScope rejects requests whose token doesn't carry the given scope.
// The "admin" scope satisfies any required scope.
func (s *Server) requireScope(scope string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			scopes, _ := r.Context().Value(scopesKey).([]string)
			if !hasScope(scopes, scope) {
				s.writeErr(w, http.StatusForbidden, fmt.Sprintf("token lacks required scope %q", scope))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

type agentKey struct{}

func noAgentTokens(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Context().Value(agentKey{}) == true {
			http.Error(w, "Agent tokens cannot manage credentials for other clients.", 403)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func hasScope(scopes []string, want string) bool {
	for _, sc := range scopes {
		if sc == want || sc == "admin" {
			return true
		}
	}
	return false
}

// allowSensitiveBody gates the body of a show-sensitive snapshot — and any
// diff derived from one — behind the admin scope. Those bodies carry
// cleartext passwords, private keys and PSKs, so they follow the audit log's
// rule rather than the ordinary read-scope one; the MCP server's refusal
// explicitly points humans at this API as the admin-gated reader, and a
// read-scope token handed to automation must not be able to collect what
// MCP withholds. Metadata stays readable either way.
func (s *Server) allowSensitiveBody(w http.ResponseWriter, r *http.Request, sensitive bool) bool {
	if !sensitive {
		return true
	}
	scopes, _ := r.Context().Value(scopesKey).([]string)
	if hasScope(scopes, "admin") {
		return true
	}
	s.writeErr(w, http.StatusForbidden, "snapshot was captured with show-sensitive and contains cleartext secrets; reading its body requires the admin scope")
	return false
}

// pageParams parses the shared pagination convention: ?limit= (default 50,
// max 500) and ?offset= (default 0). false means a 400 was already written.
func (s *Server) pageParams(w http.ResponseWriter, r *http.Request) (limit, offset int, ok bool) {
	limit = 50
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			s.writeErr(w, http.StatusBadRequest, "invalid limit")
			return 0, 0, false
		}
		limit = min(n, 500)
	}
	if v := r.URL.Query().Get("offset"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			s.writeErr(w, http.StatusBadRequest, "invalid offset")
			return 0, 0, false
		}
		offset = n
	}
	return limit, offset, true
}

// writePage writes a page of items with the total match count in
// X-Total-Count, so clients can render pagers without a second request.
func (s *Server) writePage(w http.ResponseWriter, total int, v any) {
	w.Header().Set("X-Total-Count", strconv.Itoa(total))
	s.writeJSON(w, http.StatusOK, v)
}

func (s *Server) listDevices(w http.ResponseWriter, r *http.Request) {
	limit, offset, ok := s.pageParams(w, r)
	if !ok {
		return
	}
	devices, total, err := s.Store.ListDevicesPage(r.Context(), limit, offset)
	if err != nil {
		s.Logger.Error("list devices", "error", err)
		s.writeErr(w, http.StatusInternalServerError, "storage error")
		return
	}
	s.writePage(w, total, devices)
}

func (s *Server) pathID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		s.writeErr(w, http.StatusBadRequest, "invalid id")
		return 0, false
	}
	return id, true
}

func (s *Server) listSnapshots(w http.ResponseWriter, r *http.Request) {
	id, ok := s.pathID(w, r)
	if !ok {
		return
	}
	limit, offset, ok := s.pageParams(w, r)
	if !ok {
		return
	}
	snaps, total, err := s.Store.ListSnapshotsPage(r.Context(), id, limit, offset)
	if err != nil {
		s.writeErr(w, http.StatusInternalServerError, "storage error")
		return
	}
	s.writePage(w, total, snaps)
}

// getSnapshot returns metadata; ?body=raw or ?body=canonical adds the text.
func (s *Server) getSnapshot(w http.ResponseWriter, r *http.Request) {
	id, ok := s.pathID(w, r)
	if !ok {
		return
	}
	meta, err := s.Store.GetSnapshotMeta(r.Context(), id)
	if err != nil {
		s.writeErr(w, http.StatusNotFound, "snapshot not found")
		return
	}
	resp := map[string]any{"snapshot": meta}
	if body := r.URL.Query().Get("body"); body != "" {
		if !s.allowSensitiveBody(w, r, meta.Sensitive) {
			return
		}
		rawZ, canonZ, err := s.Store.SnapshotBlobs(r.Context(), id)
		if err != nil {
			s.writeErr(w, http.StatusInternalServerError, "storage error")
			return
		}
		blob := rawZ
		if body == "canonical" {
			blob = canonZ
		}
		text, err := snapshot.Decompress(blob)
		if err != nil {
			s.writeErr(w, http.StatusInternalServerError, "decompress error")
			return
		}
		resp["body"] = text
	}
	s.writeJSON(w, http.StatusOK, resp)
}

// snapshotDiff renders the structural diff between two of a device's
// snapshots; default to the latest and previous of its export type.
func (s *Server) snapshotDiff(w http.ResponseWriter, r *http.Request) {
	id, ok := s.pathID(w, r)
	if !ok {
		return
	}
	if _, err := s.Store.GetDevice(r.Context(), id); err != nil {
		s.writeErr(w, http.StatusNotFound, "device not found")
		return
	}
	parse := func(name string) (int64, bool) {
		v := r.URL.Query().Get(name)
		if v == "" {
			return 0, true
		}
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			s.writeErr(w, http.StatusBadRequest, "invalid "+name)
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
	if oldID == 0 || newID == 0 {
		var err error
		oldID, newID, err = s.Store.LatestSnapshotPair(r.Context(), id)
		if err != nil {
			s.writeErr(w, http.StatusInternalServerError, "storage error")
			return
		}
		if oldID == 0 {
			s.writeErr(w, http.StatusBadRequest, "need two snapshots of the same export type as the latest capture (or pass both old and new)")
			return
		}
	}
	canonical := func(snapID int64) (string, bool) {
		meta, err := s.Store.GetSnapshotMeta(r.Context(), snapID)
		if err != nil || meta.DeviceID != id {
			s.writeErr(w, http.StatusNotFound, fmt.Sprintf("snapshot %d not found on this device", snapID))
			return "", false
		}
		if !s.allowSensitiveBody(w, r, meta.Sensitive) {
			return "", false
		}
		_, canonZ, err := s.Store.SnapshotBlobs(r.Context(), snapID)
		if err != nil {
			s.writeErr(w, http.StatusInternalServerError, "storage error")
			return "", false
		}
		text, err := snapshot.Decompress(canonZ)
		if err != nil {
			s.writeErr(w, http.StatusInternalServerError, "decompress error")
			return "", false
		}
		return text, true
	}
	oldC, ok := canonical(oldID)
	if !ok {
		return
	}
	newC, ok := canonical(newID)
	if !ok {
		return
	}
	var c snapshot.Canonicalizer
	diff := snapshot.Render(c.Diff(c.Canonicalize(oldC), c.Canonicalize(newC)))
	s.writeJSON(w, http.StatusOK, map[string]any{"old_id": oldID, "new_id": newID, "diff": diff})
}

func (s *Server) enqueueBackup(w http.ResponseWriter, r *http.Request) {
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
	runID, added, err := s.Engine.Enqueue(r.Context(), domain.JobConfigBackup, id, 0)
	if err != nil {
		s.writeErr(w, http.StatusInternalServerError, "enqueue error")
		return
	}
	actor, _ := r.Context().Value(actorKey).(string)
	_ = s.Store.AppendAudit(r.Context(), domain.AuditEntry{
		Actor: "api:" + actor, Action: "backup.enqueue", DeviceID: id,
		Detail: fmt.Sprintf(`{"run_id":%d}`, runID), Mutating: true,
	})
	s.writeJSON(w, http.StatusAccepted, map[string]any{"run_id": runID, "enqueued": added})
}

// configAudit runs the offline rule-based checks over the device's latest
// stored snapshot. ?category=security|legacy|operability|all (default all).
func (s *Server) configAudit(w http.ResponseWriter, r *http.Request) {
	id, ok := s.pathID(w, r)
	if !ok {
		return
	}
	if s.Engine == nil {
		s.writeErr(w, http.StatusServiceUnavailable, "engine not running")
		return
	}
	cats, ok := configaudit.ParseCategory(r.URL.Query().Get("category"))
	if !ok {
		s.writeErr(w, http.StatusBadRequest, "invalid category: want "+configaudit.CategoryChoices())
		return
	}
	if _, err := s.Store.GetDevice(r.Context(), id); err != nil {
		s.writeErr(w, http.StatusNotFound, "device not found")
		return
	}
	rep, err := s.Engine.AuditDeviceConfig(r.Context(), id, cats...)
	if err != nil {
		s.writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.writeJSON(w, http.StatusOK, rep)
}

func (s *Server) listAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := sqlite.AuditFilter{Actor: q.Get("actor"), Action: q.Get("action")}
	if v := q.Get("device_id"); v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			s.writeErr(w, http.StatusBadRequest, "invalid device_id")
			return
		}
		f.DeviceID = id
	}
	if v := q.Get("since"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			s.writeErr(w, http.StatusBadRequest, "invalid since (use a duration, e.g. 24h)")
			return
		}
		f.Since = time.Now().Add(-d)
	}
	limit, offset, ok := s.pageParams(w, r)
	if !ok {
		return
	}
	entries, total, err := s.Store.ListAuditPage(r.Context(), f, limit, offset)
	if err != nil {
		s.writeErr(w, http.StatusInternalServerError, "storage error")
		return
	}
	s.writePage(w, total, entries)
}

func (s *Server) listRuns(w http.ResponseWriter, r *http.Request) {
	limit, offset, ok := s.pageParams(w, r)
	if !ok {
		return
	}
	runs, total, err := s.Store.ListRunsPage(r.Context(), limit, offset)
	if err != nil {
		s.writeErr(w, http.StatusInternalServerError, "storage error")
		return
	}
	s.writePage(w, total, runs)
}

// device removal is a two-step confirm: it irreversibly discards the
// device's whole recorded history (snapshots, backups, WG records).
var deviceRemoveIntents = intents.NewStore[pendingDeviceRemove](confirmTTL)

type pendingDeviceRemove struct {
	DeviceID  int64
	KeepBlobs bool
}

func (s *Server) removeDevice(w http.ResponseWriter, r *http.Request) {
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
	var req struct {
		Intent    string `json:"intent"`
		KeepBlobs bool   `json:"keep_blobs"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		s.writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.Intent == "" {
		snaps, backups, bytes, err := s.Store.DeviceUsage(r.Context(), id)
		if err != nil {
			s.writeErr(w, http.StatusInternalServerError, "storage error")
			return
		}
		intent := deviceRemoveIntents.Mint(pendingDeviceRemove{DeviceID: id, KeepBlobs: req.KeepBlobs})
		s.writeJSON(w, http.StatusOK, map[string]any{
			"intent":       intent,
			"device":       dev.Name,
			"snapshots":    snaps,
			"backups":      backups,
			"backup_bytes": bytes,
			"warning":      "removal irreversibly deletes the device's recorded history; DELETE again with this intent to proceed",
		})
		return
	}

	p, found := deviceRemoveIntents.Consume(req.Intent)
	if !found || p.DeviceID != id {
		s.writeErr(w, http.StatusBadRequest, "invalid or expired intent")
		return
	}
	if err := s.Engine.RemoveDevice(r.Context(), dev, p.KeepBlobs); err != nil {
		s.writeEngineErr(w, err, http.StatusBadRequest)
		return
	}
	s.audit(r, "device.remove", id, fmt.Sprintf(`{"name":%q,"keep_blobs":%t}`, dev.Name, p.KeepBlobs))
	s.writeJSON(w, http.StatusOK, map[string]any{"removed": dev.Name})
}

// HashToken is the canonical token -> stored-hash transform, shared with the
// CLI's token-create command. Delegates to internal/authtoken.
func HashToken(raw string) string { return authtoken.Hash(raw) }

// MintToken generates a bearer-token secret in the canonical gntk_ format —
// the single implementation behind the CLI's token create and POST /tokens.
func MintToken() string { return authtoken.Mint() }

// retentionInfo exposes the engine's retention policy for the UI's admin
// page (read-only display).
func (s *Server) retentionInfo() webui.RetentionInfo {
	if s.Engine == nil {
		return webui.RetentionInfo{}
	}
	r := s.Engine.Retention
	return webui.RetentionInfo{
		ChangedDays: r.ChangedDays, UnchangedDays: r.UnchangedDays,
		BinaryDays: r.BinaryDays, BinaryKeepLast: r.BinaryKeepLast, AuditDays: r.AuditDays,
	}
}

func (s *Server) writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		// Headers (and possibly a partial body) are already sent, so the
		// client can't be told anything more useful — but this is worth
		// knowing about server-side (a client that disconnects mid-response,
		// a value that isn't actually JSON-encodable, etc).
		s.Logger.Warn("encode response failed", "error", err)
	}
}

func (s *Server) writeErr(w http.ResponseWriter, code int, msg string) {
	s.writeJSON(w, code, map[string]string{"error": msg})
}

// writeEngineErr maps an engine-layer error to a status: 502 Bad Gateway for
// jobs.ErrDeviceUnreachable (we tried to reach the device and couldn't,
// which is an upstream problem, not the caller's), falling back to
// clientCode (typically 400) otherwise.
func (s *Server) writeEngineErr(w http.ResponseWriter, err error, clientCode int) {
	if errors.Is(err, jobs.ErrDeviceUnreachable) {
		s.writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	s.writeErr(w, clientCode, err.Error())
}
