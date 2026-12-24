// Package mcpserver exposes Gonetik to AI agents over MCP. Read-only tools
// (inventory, snapshots, diffs, audit) run directly. Mutating tools return a
// pending action id plus a human-readable summary; a separate confirm_action
// tool executes it — so an agent cannot back up, restore, or reboot a device
// in a single unreviewed step. Destructive tools (restore, campaigns, change
// apply and rollback, WireGuard peer add/remove/enable/disable) are only
// registered — so only visible to a client at all — when the server is
// started with AllowDestructive.
package mcpserver

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/jobs"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

// Only the Pro composition registers this integration.
var registerAgentTools func(*Server, *mcp.Server, string)

// Server holds the MCP tools' dependencies.
type Server struct {
	Store            *sqlite.Store
	Engine           *jobs.Engine
	Logger           *slog.Logger
	AllowDestructive bool

	mu      sync.Mutex
	pending map[string]*action
}

// action is a confirmed-execution unit created by a mutating tool.
type action struct {
	// summary is what the approver reads; for a change plan it is the complete
	// command list. record is what the process log and the audit table keep —
	// sinks that outlive the plan and are read far beyond this session — and
	// for a change plan it carries a count and a digest, never the commands: a
	// masker faithful to RouterOS syntax is a parser this package should not
	// own, and a durable copy of a script is not something an audit row needs.
	summary string
	record  string
	expires time.Time
	run     func(ctx context.Context) (string, error)
}

// New builds an MCP server wrapper.
func New(st *sqlite.Store, engine *jobs.Engine, logger *slog.Logger, allowDestructive bool) *Server {
	return &Server{
		Store: st, Engine: engine, Logger: logger,
		AllowDestructive: allowDestructive,
		pending:          map[string]*action{},
	}
}

// build returns the underlying SDK server with all tools registered.
func (s *Server) build(version string) *mcp.Server {
	srv := mcp.NewServer(&mcp.Implementation{Name: "gonetik", Version: version}, nil)
	srv.AddReceivingMiddleware(s.capabilityGate)
	if raw, configured := os.LookupEnv("GONETIK_MCP_TOKEN"); configured {
		if registerAgentTools != nil && raw != "" {
			registerAgentTools(s, srv, raw)
		}
		return srv
	}
	s.registerReadOnly(srv)
	s.registerMutating(srv)
	return srv
}

// ServeStdio runs the MCP server over stdio until ctx is cancelled.
//
// The start is logged and audited with the destructive flag, because the flag
// is the whole gate: without a record of it, an operator reading the audit
// log later cannot tell which sessions had restore and apply on the menu.
func (s *Server) ServeStdio(ctx context.Context, version string) error {
	s.Logger.Info("mcp server starting", "version", version, "allow_destructive", s.AllowDestructive)
	if s.Store != nil {
		detail, _ := json.Marshal(map[string]any{"version": version, "allow_destructive": s.AllowDestructive})
		if err := s.Store.AppendAudit(ctx, domain.AuditEntry{
			Actor: "mcp", Action: "mcp.start", Detail: string(detail),
		}); err != nil {
			s.Logger.Warn("audit append failed", "error", err)
		}
	}
	return s.build(version).Run(ctx, &mcp.StdioTransport{})
}

// --- pending action registry ---

func (s *Server) stage(summary string, run func(context.Context) (string, error)) string {
	return s.stageRecorded(summary, summary, run)
}

// stageRecorded is stage for an action whose summary must not be persisted
// verbatim: record is the secret-free text the log and audit row receive.
func (s *Server) stageRecorded(summary, record string, run func(context.Context) (string, error)) string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	id := hex.EncodeToString(b)
	a := &action{summary: summary, record: record, expires: time.Now().Add(10 * time.Minute), run: run}
	s.mu.Lock()
	expired := s.evictExpiredLocked()
	s.pending[id] = a
	s.mu.Unlock()
	// One budget for the whole sweep: a blocked audit store must not multiply
	// the staging delay by the number of expired actions.
	actx, cancelAudit := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelAudit()
	s.auditAction(actx, "mcp.stage", id, a, nil)
	for expiredID, expiredAction := range expired {
		s.auditAction(actx, "mcp.expire", expiredID, expiredAction, nil)
	}
	return id
}

// evictExpiredLocked drops staged actions past their expiry that were never
// confirmed, bounding the pending map's growth under sustained use. Caller
// must hold s.mu.
func (s *Server) evictExpiredLocked() map[string]*action {
	now := time.Now()
	var expired map[string]*action
	for id, a := range s.pending {
		if now.After(a.expires) {
			if expired == nil {
				expired = make(map[string]*action)
			}
			expired[id] = a
			delete(s.pending, id)
		}
	}
	return expired
}

func (s *Server) take(id string) (*action, error) {
	s.mu.Lock()
	a, ok := s.pending[id]
	delete(s.pending, id)
	s.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("unknown or already-used action id")
	}
	if time.Now().After(a.expires) {
		s.auditAction(context.Background(), "mcp.expire", id, a, nil)
		return nil, fmt.Errorf("action id expired (10 min limit); request it again")
	}
	return a, nil
}

// The audit log is readable without permission to execute destructive tools.
// Correlate lifecycle records with a digest, never a live confirmation token.
// Records use the caller's secret-free description, not the approval summary.
func (s *Server) auditAction(ctx context.Context, event, id string, a *action, runErr error) {
	if s.Store == nil {
		return
	}
	actx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	detail, _ := json.Marshal(map[string]any{
		"action_ref": fmt.Sprintf("%x", sha256.Sum256([]byte(id))),
		"summary":    a.record, "error": errString(runErr),
		"expires_at": a.expires.UTC().Format(time.RFC3339), "allow_destructive": s.AllowDestructive,
	})
	if err := s.Store.AppendAudit(actx, domain.AuditEntry{
		Actor: "mcp", Action: event, Detail: string(detail), Mutating: event == "mcp.confirm",
	}); err != nil {
		s.Logger.Warn("audit append failed", "event", event, "error", err)
	}
}

// device resolves a device by name (preferred) or id form.
func (s *Server) device(ctx context.Context, name string) (domain.Device, error) {
	return s.Store.DeviceByName(ctx, name)
}
