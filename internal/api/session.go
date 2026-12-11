package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/BlackVS/gonetik/internal/authflow"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/webui"
)

// Browser sessions: POST /login exchanges a bearer-token secret for an
// HttpOnly session cookie (+ a CSRF token), so a web UI never has to hold
// the raw token in script-accessible storage. Sessions are in-memory by
// design — a daemon restart just means logging in again — with a sliding
// expiry and the same scopes as the token they were minted from.

const (
	// The name lives in the webui package, which also has to recognize it (to
	// tell an expired session from a first-time visitor). One definition.
	sessionCookie = webui.SessionCookie
	sessionTTL    = 12 * time.Hour
	// loginWindow/loginBurst rate-limit failed logins per remote IP: the
	// login endpoint is the only unauthenticated surface that touches
	// secrets, so brute force gets throttled hard.
	loginWindow = time.Minute
	loginBurst  = 10
)

type webSession struct {
	tokenName string // token sessions: the minting token's name
	user      string // user sessions: the account name
	userID    int64
	epoch     int64 // users.session_epoch at login; re-checked on resolve
	ip        string
	created   time.Time
	lastSeen  time.Time
	scopes    []string
	csrf      string
	expires   time.Time
}

type sessionStore struct {
	mu       sync.Mutex
	sessions map[string]*webSession
}

func newSessionStore() *sessionStore {
	return &sessionStore{sessions: map[string]*webSession{}}
}

// sessions returns the server's session store, created on first use so a
// Server literal (tests) needs no constructor.
func (s *Server) sessionStore() *sessionStore {
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	if s.sess == nil {
		s.sess = newSessionStore()
	}
	return s.sess
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// create mints a session from the template (identity + scopes; csrf and
// expiry are filled in here) and sweeps expired ones so the map stays
// bounded. The returned id is the only thing that ever becomes a cookie —
// pending pre-2FA state never touches this store, so fixation cannot occur.
func (st *sessionStore) create(ws webSession) (id, csrf string) {
	id, csrf = randomHex(32), randomHex(32)
	st.mu.Lock()
	defer st.mu.Unlock()
	now := time.Now()
	for k, s := range st.sessions {
		if now.After(s.expires) {
			delete(st.sessions, k)
		}
	}
	ws.csrf = csrf
	ws.expires = now.Add(sessionTTL)
	ws.created = now
	ws.lastSeen = now
	st.sessions[id] = &ws
	return id, csrf
}

// listForUser returns one user's live sessions.
func (st *sessionStore) listForUser(userID int64, currentID string) []webui.SessionInfo {
	st.mu.Lock()
	defer st.mu.Unlock()
	now := time.Now()
	var out []webui.SessionInfo
	for id, s := range st.sessions {
		if s.userID != userID || now.After(s.expires) {
			continue
		}
		out = append(out, webui.SessionInfo{
			ID: id, IP: s.ip, Created: s.created, LastSeen: s.lastSeen, Current: id == currentID,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out
}

// deleteOwned drops a session only if it belongs to userID, so one user can
// never revoke another's session.
func (st *sessionStore) deleteOwned(id string, userID int64) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	s, ok := st.sessions[id]
	if !ok || s.userID != userID {
		return false
	}
	delete(st.sessions, id)
	return true
}

// deleteOthers drops every session of userID except keep.
func (st *sessionStore) deleteOthers(userID int64, keep string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	for id, s := range st.sessions {
		if s.userID == userID && id != keep {
			delete(st.sessions, id)
		}
	}
}

// lookup returns a live session and slides its expiry.
func (st *sessionStore) lookup(id string) (*webSession, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	ws, ok := st.sessions[id]
	if !ok {
		return nil, false
	}
	now := time.Now()
	if now.After(ws.expires) {
		delete(st.sessions, id)
		return nil, false
	}
	ws.expires = now.Add(sessionTTL)
	ws.lastSeen = now
	return ws, true
}

func (st *sessionStore) delete(id string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	delete(st.sessions, id)
}

// login exchanges a token secret for a session cookie. Unauthenticated (it
// IS the authentication), rate-limited per IP on failures.
func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	store := s.sessionStore()
	ip := webui.ClientIP(r)
	// One per-IP failure budget across BOTH login surfaces: the same limiter
	// the gosec2fa flow charges for user logins, addressed with the module's
	// key. A separate counter here would let an attacker alternate between
	// the token and password doors and get twice the guesses per window.
	if _, ok := s.limiter().Allowed(authflow.IPKey(ip)); !ok {
		s.writeErr(w, http.StatusTooManyRequests, "too many failed logins; try again later")
		return
	}
	var req struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Token == "" {
		s.writeErr(w, http.StatusBadRequest, "pass {\"token\": \"...\"} (an API token secret)")
		return
	}
	sum := sha256.Sum256([]byte(req.Token))
	name, scopes, err := s.Store.TokenByHash(r.Context(), hex.EncodeToString(sum[:]))
	if err != nil {
		// Audit the lockout transition exactly once, like the flow's fail():
		// Fail returns true only on the failure that trips the shared window,
		// and the token door must not swallow that signal now that both
		// surfaces share one budget.
		if s.limiter().Fail(authflow.IPKey(ip)) {
			s.auditAuth(r.Context(), "auth.lockout", "web:?", ip, "failure limit reached")
		}
		s.auditAuth(r.Context(), "auth.login_failed", "web:?", ip, "invalid token")
		s.writeErr(w, http.StatusUnauthorized, "invalid token")
		return
	}
	id, csrf := store.create(webSession{tokenName: name, scopes: scopes})
	s.auditAuth(r.Context(), "auth.login", "web:"+name, ip, "token")
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: id, Path: "/",
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
		MaxAge: int(sessionTTL / time.Second),
	})
	s.writeJSON(w, http.StatusOK, map[string]any{
		"actor": name, "scopes": scopes, "csrf_token": csrf,
		"expires_in": sessionTTL.String(),
	})
}

// logout deletes the cookie's session. No scope is required — you can always
// log yourself out — but a live session must still prove the request came
// from the app: an unprotected logout is a state-changing POST that any site
// could make a visitor's browser send, ending their session for them.
// Clearing the cookie of an already-dead session needs no proof.
func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		if ws, found := s.sessionStore().lookup(c.Value); found {
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(ws.csrf)) != 1 {
				s.writeErr(w, http.StatusForbidden, "missing or invalid X-CSRF-Token")
				return
			}
			s.sessionStore().delete(c.Value)
		}
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: "", Path: "/",
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: -1,
	})
	s.writeJSON(w, http.StatusOK, map[string]any{"logged_out": true})
}

// webSessions adapts the server's session store to the web UI's Sessions
// interface, so /ui and /api/v1 share one login.
type webSessions struct{ s *Server }

func (ws webSessions) Resolve(r *http.Request) (webui.Session, bool) {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return webui.Session{}, false
	}
	sess, ok := ws.s.sessionStore().lookup(c.Value)
	if !ok {
		return webui.Session{}, false
	}
	// User sessions re-validate against the DB per request: the sliding TTL
	// means an active session never expires on its own, so this is how CLI
	// disable / set-password / reset-2fa take effect on live sessions.
	if sess.userID != 0 {
		epoch, disabled, err := ws.s.Store.UserEpoch(r.Context(), sess.userID)
		if err != nil || disabled || epoch != sess.epoch {
			ws.s.sessionStore().delete(c.Value)
			return webui.Session{}, false
		}
		return webui.Session{
			Actor: "user:" + sess.user, User: sess.user, UserID: sess.userID,
			ID: c.Value, Scopes: sess.scopes, CSRF: sess.csrf,
		}, true
	}
	// Token sessions get the same treatment: a revoked or expired token must
	// not keep browsing through a session it minted earlier.
	scopes, ok := ws.s.validTokenScopes(r.Context(), sess.tokenName)
	if !ok {
		ws.s.sessionStore().delete(c.Value)
		return webui.Session{}, false
	}
	return webui.Session{Actor: "web:" + sess.tokenName, ID: c.Value, Scopes: scopes, CSRF: sess.csrf}, true
}

// ListSessions, RevokeSession and RevokeOtherSessions back the account
// page's session management. All are scoped to the calling user.
func (ws webSessions) ListSessions(userID int64, currentID string) []webui.SessionInfo {
	return ws.s.sessionStore().listForUser(userID, currentID)
}

func (ws webSessions) RevokeSession(id string, userID int64) bool {
	return ws.s.sessionStore().deleteOwned(id, userID)
}

func (ws webSessions) RevokeOtherSessions(userID int64, keep string) {
	ws.s.sessionStore().deleteOthers(userID, keep)
}

func (ws webSessions) Login(ctx context.Context, token, ip string) (*http.Cookie, error) {
	store := ws.s.sessionStore()
	if _, ok := ws.s.limiter().Allowed(authflow.IPKey(ip)); !ok {
		return nil, fmt.Errorf("too many failed logins; try again later")
	}
	sum := sha256.Sum256([]byte(token))
	name, scopes, err := ws.s.Store.TokenByHash(ctx, hex.EncodeToString(sum[:]))
	if err != nil {
		// Audit the lockout transition exactly once (see Server.login).
		if ws.s.limiter().Fail(authflow.IPKey(ip)) {
			ws.s.auditAuth(ctx, "auth.lockout", "web:?", ip, "failure limit reached")
		}
		ws.s.auditAuth(ctx, "auth.login_failed", "web:?", ip, "invalid token")
		return nil, fmt.Errorf("invalid token")
	}
	id, _ := store.create(webSession{tokenName: name, scopes: scopes})
	ws.s.auditAuth(ctx, "auth.login", "web:"+name, ip, "token")
	return sessionCookieFor(id), nil
}

// LoginPassword is the user-account first factor, delegated to the gosec2fa
// flow: it rate-limits, burns a dummy hash for unknown users so timing
// stays flat, rehashes lagging parameters on success, and decides whether
// the login completes, demands an enrolled factor, or forces enrollment.
func (ws webSessions) LoginPassword(ctx context.Context, username, password, ip string) (webui.LoginResult, error) {
	fl, _, err := ws.s.authStack()
	if err != nil {
		return webui.LoginResult{}, err
	}
	step, err := fl.PasswordLogin(ctx, username, password, ip)
	return ws.stepToResult(ctx, step, ip, ws.flowErr("password login", err))
}

// HasUsers picks the web UI's default login step: token when no accounts
// exist yet (bootstrap), password otherwise.
func (ws webSessions) HasUsers(ctx context.Context) bool {
	n, err := ws.s.Store.CountUsers(ctx)
	return err == nil && n > 0
}

func sessionCookieFor(id string) *http.Cookie {
	return &http.Cookie{
		Name: sessionCookie, Value: id, Path: "/",
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
		MaxAge: int(sessionTTL / time.Second),
	}
}

func (ws webSessions) Logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		ws.s.sessionStore().delete(c.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: "", Path: "/",
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: -1,
	})
}

// sessionAuth is the cookie branch of the auth middleware: resolve the
// session, then — for mutating methods — require the CSRF header to match.
// Bearer requests never reach here and are CSRF-exempt (no ambient
// authority: a browser can't be tricked into attaching a header it doesn't
// know).
func (s *Server) sessionAuth(w http.ResponseWriter, r *http.Request) (actor string, scopes []string, ok bool) {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		s.writeErr(w, http.StatusUnauthorized, "missing bearer token or session")
		return "", nil, false
	}
	ws, found := s.sessionStore().lookup(c.Value)
	if !found {
		s.writeErr(w, http.StatusUnauthorized, "session expired; log in again")
		return "", nil, false
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
	default:
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(ws.csrf)) != 1 {
			s.writeErr(w, http.StatusForbidden, "missing or invalid X-CSRF-Token")
			return "", nil, false
		}
	}
	if ws.user != "" {
		// Same per-request re-validation the UI's Resolve does.
		epoch, disabled, err := s.Store.UserEpoch(r.Context(), ws.userID)
		if err != nil || disabled || epoch != ws.epoch {
			s.sessionStore().delete(c.Value)
			s.writeErr(w, http.StatusUnauthorized, "session expired; log in again")
			return "", nil, false
		}
		return "user:" + ws.user, ws.scopes, true
	}
	// Token sessions re-validate against the minting token, so revoking or
	// expiring a token kills its live sessions too — with the token's
	// CURRENT scopes, not the ones cached at login.
	scopes, ok = s.validTokenScopes(r.Context(), ws.tokenName)
	if !ok {
		s.sessionStore().delete(c.Value)
		s.writeErr(w, http.StatusUnauthorized, "session expired; log in again")
		return "", nil, false
	}
	return "web:" + ws.tokenName, scopes, true
}

// validTokenScopes re-checks a session's minting token: it must still exist
// and be unexpired. Fails closed on storage errors — the same trade the
// user-session epoch check makes.
func (s *Server) validTokenScopes(ctx context.Context, tokenName string) ([]string, bool) {
	scopes, err := s.Store.TokenScopesByName(ctx, tokenName)
	if err != nil {
		return nil, false
	}
	return scopes, true
}

// auditAuth records an authentication event (greenfield as of this
// milestone: logins were previously unaudited). Never include secrets.
func (s *Server) auditAuth(ctx context.Context, action, actor, ip, detail string) {
	d, _ := json.Marshal(map[string]string{"ip": ip, "detail": detail})
	_ = s.Store.AppendAudit(ctx, domain.AuditEntry{
		Actor: actor, Action: action, Detail: string(d),
	})
}
