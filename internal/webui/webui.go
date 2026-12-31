// Package webui is Gonetik's embedded web GUI: server-rendered html/template
// pages progressively enhanced with a vendored htmx (see static/VENDOR.md)
// and live-updated over the API's SSE stream. It is served by the same
// listener as the REST API (same origin — no CORS), authenticates with the
// API layer's browser sessions, and calls the Store/Engine directly like the
// CLI does, so its behavior cannot drift from the other surfaces.
package webui

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/jobs"
	"github.com/BlackVS/gonetik/internal/releasefeed"
	"github.com/BlackVS/gonetik/internal/selfupdate"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/BlackVS/gonetik/deps/gosec2fa/intents"
)

//go:embed templates/* static/*
var baseAssets embed.FS

// assetVersion fingerprints the embedded stylesheet and scripts, and is
// appended to their URLs (?v=…). The assets are served with a long
// Cache-Control, and their paths never change — so without this a browser that
// visited the old version keeps using the cached app.css and app.js against the
// NEW html for up to an hour after an upgrade. A stylesheet from the previous
// release rendering this release's markup is a bug report nobody can reproduce.
// Content-derived, not the build version: it changes exactly when the bytes do,
// which is also what makes a dev rebuild take effect immediately.
var assetVersion = fingerprintAssets()

func fingerprintAssets() string {
	h := sha256.New()
	for _, name := range []string{"static/app.css", "static/app.js", "static/htmx.min.js", "static/sse.js"} {
		b, err := assets.ReadFile(name)
		if err != nil {
			continue
		}
		h.Write(b)
	}
	return hex.EncodeToString(h.Sum(nil))[:10]
}

// Session is a resolved browser session.
type Session struct {
	Actor  string
	User   string // set only for user-account sessions ("alice"), empty for token sessions
	UserID int64
	ID     string // this session's id, so the account page can mark "current"
	Scopes []string
	CSRF   string
}

// SessionInfo is one live session of a user, for the account page.
type SessionInfo struct {
	ID       string
	IP       string
	Created  time.Time
	LastSeen time.Time
	Current  bool
}

// LoginResult is one step outcome of the user login flow. Exactly one of
// Cookie (login complete) or Pending (a second factor is outstanding; the
// opaque one-shot handle rides a hidden form field) is set.
type LoginResult struct {
	Cookie     *http.Cookie
	Pending    string
	TOTP       bool   // the pending user can verify with an authenticator code
	Passkeys   bool   // the pending user can verify with a passkey
	Recovery   bool   // the pending user has at least one recovery code left
	MustEnroll bool   // require_2fa covers the user and nothing is enrolled
	EnrollURL  string // otpauth:// URL for the forced-enrollment QR
	EnrollKey  string // the same seed in base32, for manual entry
}

// IsAdmin reports whether the session may perform mutating actions.
func (s Session) IsAdmin() bool {
	for _, sc := range s.Scopes {
		if sc == "admin" {
			return true
		}
	}
	return false
}

// Account-2FA sentinels the flow-backed Sessions methods return so the
// handlers can map an EXPECTED refusal to the right client status instead of
// treating every failure as a 400. Anything NOT one of these is a server
// fault (500) — the enroll guard must FAIL CLOSED: guessing "not enrolled" on
// an unreadable factor would let an enroll POST silently reset a working
// second factor.
var (
	// ErrAlreadyEnrolled: a confirmed authenticator already exists (409).
	ErrAlreadyEnrolled = errors.New("an authenticator is already enrolled")
	// ErrKeepTOTP: disabling the authenticator would lock the user out (409).
	ErrKeepTOTP = errors.New("Keep your authenticator enabled. Turning it off would also remove your recovery codes and block sign-in")
	// ErrBadCode: the confirmation code did not verify (400).
	ErrBadCode = errors.New("that code is not right — check your authenticator and try again")
	// ErrEnrollExpired: no staged enrollment to confirm (400, restart).
	ErrEnrollExpired = errors.New("start the enrollment again")
	// ErrStorage: a store read or write failed (500). The api layer maps the
	// flow's opaque storage sentinel to this one after logging the underlying
	// cause — the login card renders err.Error() verbatim, so the message must
	// be one a user can act on, never an internal "authflow:" string.
	ErrStorage = errors.New("temporary server problem — try again in a moment")
)

// Sessions is the browser-session surface the UI borrows from the API layer
// (one session store for /api/v1 and /ui, so a login works for both).
type Sessions interface {
	// Resolve returns the live session for the request's cookie.
	Resolve(r *http.Request) (Session, bool)
	// Login validates a token secret and mints a session; the returned
	// cookie must be set on the response. ip feeds the failed-login rate
	// limiter shared with POST /api/v1/login.
	Login(ctx context.Context, token, ip string) (*http.Cookie, error)
	// LoginPassword is the user-account first factor; see LoginResult.
	LoginPassword(ctx context.Context, username, password, ip string) (LoginResult, error)
	// VerifyTOTP and VerifyRecovery complete a pending login with a second
	// factor; handle is the one-shot LoginResult.Pending value.
	VerifyTOTP(ctx context.Context, handle, code, ip string) (LoginResult, error)
	VerifyRecovery(ctx context.Context, handle, code, ip string) (LoginResult, error)
	// ConfirmEnroll finishes forced enrollment, returning the one-time
	// recovery codes to display.
	ConfirmEnroll(ctx context.Context, handle, code, ip string) (LoginResult, []string, error)
	// WebAuthn (passkeys and security keys). Begin* return the browser's
	// ceremony options as JSON plus a one-shot ceremony handle; Finish*
	// validate the response carried by the request body. The step-up pair
	// runs the relaxed (touch-only) second-factor assertion, which accepts
	// BOTH kinds — one "Use a security key" button covers passkeys too.
	BeginPasskeyLogin(ctx context.Context, ip string) (options []byte, ceremony string, err error)
	FinishPasskeyLogin(ctx context.Context, ceremony, ip string, r *http.Request) (*http.Cookie, error)
	BeginSecurityKeyStepUp(ctx context.Context, pending, ip string) (options []byte, ceremony string, err error)
	FinishSecurityKeyStepUp(ctx context.Context, pending, ceremony, ip string, r *http.Request) (LoginResult, error)
	BeginPasskeyRegistration(ctx context.Context, userID int64) (options []byte, ceremony string, err error)
	FinishPasskeyRegistration(ctx context.Context, userID int64, ceremony, nickname string, r *http.Request) error
	BeginSecurityKeyRegistration(ctx context.Context, userID int64) (options []byte, ceremony string, err error)
	FinishSecurityKeyRegistration(ctx context.Context, userID int64, ceremony, nickname string, r *http.Request) error
	// Account 2FA management (the settings page). The orchestration —
	// staging an unconfirmed seed, confirming it, minting recovery codes,
	// clearing the factor — lives in the api layer's gosec2fa flow, so the
	// UI never touches seeds, the secret box or the code verifier itself.
	// The guardrails around them (current password, session revocation)
	// stay here, where the session lives. ip is recorded on the flow's
	// audit events (auth.2fa_enroll_started / 2fa_enrolled / 2fa_disabled /
	// recovery_regenerated), so settings-page actions carry their source
	// address like the login path does.
	StartTOTPEnroll(ctx context.Context, userID int64, ip string) (secretKey, otpauthURL string, err error)
	ConfirmTOTPEnroll(ctx context.Context, userID int64, code, ip string) (recoveryCodes []string, err error)
	DisableTOTP(ctx context.Context, userID int64, ip string) error
	RegenerateRecovery(ctx context.Context, userID int64, ip string) (recoveryCodes []string, err error)
	// TOTPEnrolled reports whether a CONFIRMED authenticator exists; the
	// error is never swallowed (guessing "no" would let an enroll POST
	// silently reset a working second factor).
	TOTPEnrolled(ctx context.Context, userID int64) (bool, error)

	// HasUsers picks the default login step: token when no accounts exist.
	HasUsers(ctx context.Context) bool
	// ListSessions returns a user's live sessions (current one flagged).
	ListSessions(userID int64, currentID string) []SessionInfo
	// RevokeSession drops one of the user's own sessions.
	RevokeSession(id string, userID int64) bool
	// RevokeOtherSessions drops every session of the user except keep (used
	// after a password change).
	RevokeOtherSessions(userID int64, keep string)
	// Logout deletes the request's session and clears the cookie.
	Logout(w http.ResponseWriter, r *http.Request)
}

// Config wires the UI's dependencies.
type Config struct {
	Store       *sqlite.Store
	Engine      *jobs.Engine // nil renders a read-only UI with actions disabled
	Sessions    Sessions
	Logger      *slog.Logger
	Version     string
	ServerLeaf  []byte
	TLSCall     func(context.Context, string) (selfupdate.TLSPreview, error)
	UpgradeCall func(context.Context, string, string, any) (selfupdate.Status, error)
	// Retention contains legacy configuration values, shown alongside selection on the admin
	// page (it is config-driven, not editable at runtime).
	Retention RetentionInfo
	// Require2FA mirrors auth.require_2fa for the admin page's read-only
	// authentication panel.
	Require2FA         string
	ExternalURL        string
	HostExternalURL    string
	ExternalURLManaged bool
	// InstanceBackup locates the whole-service backup's state for the
	// read-only card on the Instance page.
	InstanceBackup InstanceBackupInfo
	// RunDetached runs fn on a server-lifetime context (the API layer's
	// background machinery): shutdown signals ctx and waits for fn.
	RunDetached func(name string, fn func(ctx context.Context))
	// Now is the clock for TOTP confirmation on the account page and for the
	// ages on the Instance page's backup card; nil means time.Now.
	Now func() time.Time
}

// RetentionInfo is the retention policy in display form.
type RetentionInfo struct {
	ChangedDays, UnchangedDays, BinaryDays, BinaryKeepLast, AuditDays int
}

type ui struct {
	Config
	releaseLookup func(context.Context, string) (releasefeed.Release, error)
	root          *template.Template // layout + shared blocks (confirm dialog, ...)
	pages         map[string]*template.Template
	// confirms backs the shared destructive-action confirm dialog — the same
	// two-step intent semantics as the REST API and MCP (gosec2fa/intents).
	confirms *intents.Store[pendingAction]
	// flashes holds one-shot success messages across a redirect. The message
	// text used to ride the ?flash= query param: escaped, so never XSS, but it
	// still let anyone put arbitrary words inside a trusted success banner on
	// a real gonetik page — the same phishing primitive the login page's
	// reason whitelist removed (see loginReasons). Now the param carries only
	// an opaque token and the text never leaves the server.
	flashes *intents.Store[string]
}

// totpReader is the single store read the re-enrollment guard turns on. The
// enroll guard moved into the flow-backed Sessions with the account page, so
// the ui no longer reads it directly — the type remains for the test double
// that makes that read fail (a fault a real *sqlite.Store cannot produce,
// since UserTOTP and UserByName read the same users row).
type totpReader interface {
	UserTOTP(ctx context.Context, id int64) (sealed []byte, confirmed bool, lastStep int64, err error)
}

// pendingAction stages one destructive form submission across the confirm
// round-trip: the original form values replay on the confirmed request.
type pendingAction struct {
	Kind string
	// Path is the URL that minted the intent. Kind alone is per-action-type,
	// not per-resource, so without this a confirm staged for device 1's restore
	// would execute against /ui/devices/2/restore — same kind, wrong device
	// (and the audit entry would name the wrong one).
	Path   string
	Values url.Values
	// Phrase, when set, is text the operator must retype before the action
	// runs — the device's own name, for the actions where a reflexive second
	// click is the whole risk. Staged with the intent, so the requirement is
	// the server's and cannot be dropped by editing the page.
	Phrase string
}

// confirmModal is the data for the shared confirm-dialog fragment.
type confirmModal struct {
	CancelURL       string // Standalone provider preview for a native form POST.
	AllowProtection bool
	Label           string
	Summary         string
	Warning         string
	Action          string // POST target (the same URL that minted the intent)
	Intent          string
	CSRF            string
	// Phrase is the text the operator must retype; empty for a plain confirm.
	Phrase string
	// Error is shown when a retyped phrase did not match, on the re-minted
	// dialog that lets them try again.
	Error string
}

// confirmed implements the UI's two-step confirm: a request without an
// intent stages the form values and renders the confirm dialog (returning
// ok=false); a request with a valid intent replays the staged values and
// returns them to execute. An intent is bound to both its kind and the URL
// that minted it, so it can be redeemed only by the exact action and resource
// the user actually confirmed.
//
// The confirm dialog posts only csrf+intent, so the original form's fields
// (a password, a backup id, a peer name) are absent from the second request.
// They are merged back into r.Form/r.PostForm here — otherwise every handler
// that reads one with r.FormValue after confirming would silently see an
// empty value.
//
// The replay happens here, after the kind check and Consume, and nowhere else:
// a handler must read a staged field from the returned values (or via
// r.FormValue *after* this returns ok), never from r before calling this. An
// upstream replay would inject one action's staged fields — a password, a
// backup id — into any other handler that reads the same field name.
func (u *ui) confirmed(w http.ResponseWriter, r *http.Request, kind, summary, warning string) (url.Values, bool) {
	return u.confirmedTyping(w, r, kind, summary, warning, "")
}

// confirmedTyping is confirmed() with a phrase the operator must retype before
// the action runs — the device's own name, for the irreversible ones. A modal
// answers a click with another click, which is exactly the reflex that deletes
// the wrong device; making someone type "core1" makes them read which device
// they are on. The check is server-side (the phrase is staged with the intent),
// so it holds with JavaScript off and cannot be removed by editing the page;
// app.js only adds the courtesy of keeping the button disabled until it matches.
//
// A mismatch re-mints the intent and re-renders the dialog with an error rather
// than burning the confirmation: the one-shot intent is spent by Consume, and
// making a typo cost the operator the whole round-trip would just train them to
// paste faster.
func (u *ui) confirmedTyping(w http.ResponseWriter, r *http.Request, kind, summary, warning, phrase string) (url.Values, bool) {
	label := map[string]string{
		"report-create": "Create report task", "report-edit": "Save report task", "report-run": "Send fleet report", "report-toggle": "Change report schedule",
		"copy-create": "Create copy definition", "copy-edit": "Save copy settings", "copy-target": "Update copy targets",
		"recovery-protect": "Protect collection", "recovery-unprotect": "Remove protection", "recovery-delete": "Delete recovered collection", "recovery-associate": "Change recovery association",
		"config_backup-create": "Create config backup", "binary_backup-create": "Create binary backup",
		"backup-delete":     "Delete backup",
		"notification-test": "Send test notification",
		"instance-tls":      "Replace HTTPS certificate",
		"instance-upgrade":  "Upgrade Gonetik",
		"config-check-run":  "Run config check",
		"s3-inspect":        "Inspect saved destination", "s3-delete": "Delete destination",
		"s3-alert-enable": "Enable S3 notifications", "s3-alert-disable": "Disable S3 notifications",
		"s3-monitor-enable": "Enable automatic S3 checks", "s3-monitor-disable": "Disable automatic S3 checks",
		"backup-protect":   "Protect backup",
		"backup-unprotect": "Remove protection",
		"group-delete":     "Delete group", "group-member-remove": "Remove from group",
		"token-revoke": "Revoke API token", "credential-delete": "Delete credential",
		"session-revoke": "Revoke session", "device-remove": "Remove device",
		"device-restore": "Restore backup", "job-delete": "Delete scheduled job",
		"device-trust-hostkey":      "Trust replacement key",
		"device-forwarder-schedule": "Schedule checks",
		"device-forwarders":         "Compare forwarders",
		"device-dns-flush":          "Flush cache & recheck",
		"device-doh-provider":       "Switch DoH provider",
		"device-doh":                "Confirm DNS action",
		"device-update":             "Install update", "change-apply": "Apply change",
		"device-channel-transition": "Change release channel",
		"change-rollback":           "Roll back change", "campaign-run": "Run campaign",
		"campaign-resume": "Resume campaign", "campaign-abort": "Abort campaign",
		"wg-remove": "Remove peer", "fw-remove-member": "Remove member", "fw-unbind": "Unbind device",
		"fw-plan": "Create firewall plan", "retention-legacy": "Use legacy retention", "retention-calendar": "Activate retention policy",
	}[kind]
	if label == "" {
		label = "Confirm action"
	}
	if tok := r.FormValue("intent"); tok != "" {
		p, ok := u.confirms.Consume(tok)
		if !ok || p.Kind != kind || p.Path != r.URL.Path {
			u.fail(w, r, http.StatusBadRequest, "invalid or expired confirmation; try again")
			return nil, false
		}
		if p.Phrase != "" && strings.TrimSpace(r.FormValue("confirm_text")) != p.Phrase {
			retry := u.confirms.Mint(pendingAction{Kind: p.Kind, Path: p.Path, Values: p.Values, Phrase: p.Phrase})
			u.renderBlock(w, "confirm-modal", page{Data: confirmModal{
				Label:   label,
				Summary: summary, Warning: warning, Action: r.URL.Path, Intent: retry,
				CSRF: session(r).CSRF, Phrase: p.Phrase,
				Error: fmt.Sprintf("That does not match %q.", p.Phrase),
			}})
			return nil, false
		}
		replayForm(r, p.Values)
		return p.Values, true
	}
	_ = r.ParseForm()
	var cancelURL string
	if kind == "device-doh-provider" && r.Header.Get("HX-Request") != "true" {
		if id, err := pathID(r); err == nil {
			cancelURL = fmt.Sprintf("/ui/devices/%d?tab=dns#doh-provider", id)
		}
	}
	tok := u.confirms.Mint(pendingAction{Kind: kind, Path: r.URL.Path, Values: r.PostForm, Phrase: phrase})
	u.renderBlock(w, "confirm-modal", page{Data: confirmModal{
		CancelURL:       cancelURL,
		AllowProtection: kind == "config_backup-create" || kind == "binary_backup-create",
		Label:           label,
		Summary:         summary, Warning: warning, Action: r.URL.Path, Intent: tok,
		CSRF: session(r).CSRF, Phrase: phrase,
	}})
	return nil, false
}

// replayForm merges staged values onto the request, leaving the confirm
// dialog's own fields (csrf, intent) intact.
func replayForm(r *http.Request, staged url.Values) {
	_ = r.ParseForm()
	if r.PostForm == nil {
		r.PostForm = url.Values{}
	}
	if r.Form == nil {
		r.Form = url.Values{}
	}
	for k, vs := range staged {
		if k == "csrf" || k == "intent" {
			continue
		}
		r.PostForm[k] = vs
		r.Form[k] = vs
	}
}

// Handler builds the routed UI handler, to be mounted at /ui.
func Handler(c Config) http.Handler { return newUI(c).routes() }

// confirmTTL is gonetik POLICY, passed to the gosec2fa intents stores
// explicitly: a module release changing its default must not silently
// resize the confirm window here.
const confirmTTL = 10 * time.Minute

func newUI(c Config) *ui {
	if c.TLSCall == nil {
		c.TLSCall = selfupdate.LocalTLS
	}
	if c.UpgradeCall == nil {
		c.UpgradeCall = selfupdate.LocalCall
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	root, pages := parseTemplates()
	return &ui{
		Config: c, root: root, pages: pages,
		confirms: intents.NewStore[pendingAction](confirmTTL),
		flashes:  intents.NewStore[string](confirmTTL),
	}
}

func (u *ui) routes() http.Handler {
	r := chi.NewRouter()
	staticFS, _ := fs.Sub(assets, "static")
	r.Get("/static/app.js", serveEditionAsset("static/app.js", "text/javascript; charset=utf-8"))
	r.Get("/static/app.css", serveEditionAsset("static/app.css", "text/css; charset=utf-8"))
	r.Handle("/static/*", http.StripPrefix("/ui/static/",
		cacheControl(http.FileServer(http.FS(staticFS)))))

	r.Get("/login", u.loginPage)
	r.Post("/login", u.loginSubmit)
	r.Post("/login/password", u.loginPasswordSubmit)
	r.Post("/login/totp", u.loginTOTP)
	r.Post("/login/recovery", u.loginRecovery)
	r.Post("/login/recovery-step", u.loginRecoveryStep)
	r.Post("/login/enroll", u.loginEnroll)
	r.Post("/login/passkey/begin", u.passkeyLoginBegin)
	r.Post("/login/passkey/finish", u.passkeyLoginFinish)
	// The step-up endpoints keep their /passkey/ paths but run the relaxed
	// (touch-only) assertion since v0.5.0: one ceremony serves security keys
	// and passkeys alike.
	r.Post("/login/passkey/step-up/begin", u.passkeyStepUpBegin)
	r.Post("/login/passkey/step-up/finish", u.passkeyStepUpFinish)

	u.registerForwarders(r)
	if registerEventRoutes != nil {
		registerEventRoutes(u, r)
	}
	r.With(dnsProbeForm, u.requireSession).Post("/devices/{id}/dns-probes", u.deviceDNSProbes)
	r.Group(func(r chi.Router) {
		r.Use(u.requireSession)
		// Logout lives inside the session group: it is a state-changing POST,
		// and outside it nothing checked the CSRF token the layout's form
		// dutifully sends — so any site could force-log-out a visitor. With
		// no session at all, requireSession just sends them to the login page,
		// which is where a logout was headed anyway.
		r.Post("/logout", u.logout)
		r.Get("/", u.dashboard)
		r.Get("/security", u.securityPage)
		r.Get("/security/config-checks", u.configChecksPage)
		r.Get("/security/config-checks/{id}", u.configCheckPage)
		r.Post("/security/config-checks/{id}/run", u.configCheckRun)
		r.Post("/security/refresh", u.securityRefresh)
		r.Get("/security/devices/{id}", u.securityDevice)
		r.Get("/security/devices/{id}/decisions", u.securityDecisionHistory)
		r.Get("/security/devices/{id}/decisions/{decision}/evidence", u.securityDecisionEvidence)
		r.Post("/security/devices/{id}/decisions", u.securityDecision)
		r.Post("/security/devices/{id}/decisions/revoke", u.securityDecisionRevoke)
		r.Get("/recovery", u.recoveryList)
		r.Get("/recovery/{operation}", u.recoveryDetail)
		r.Post("/recovery/{operation}/{action}", u.recoveryAction)
		r.Get("/recovery/{operation}/devices/{device}", u.recoveryAssociation)
		r.Post("/recovery/{operation}/devices/{device}", u.recoveryAssociation)
		r.Get("/recovery/{operation}/artifacts/{artifact}", u.recoveryArtifact)
		r.Get("/recovery/{operation}/artifacts/{artifact}/download", u.recoveryDownload)
		r.Get("/devices", u.devices)
		r.Get("/devices/{id}", u.devicePage)
		r.Get("/devices/{id}/setup", u.deviceProvision)
		r.Post("/devices/{id}/setup", u.deviceProvision)
		r.Post("/devices", u.deviceAdd)
		r.Post("/devices/{id}/edit", u.deviceEdit)
		r.Post("/devices/{id}/groups", u.deviceGroups)
		r.Post("/devices/{id}/backup", u.deviceBackup)
		r.Post("/admin/notifications", u.notificationsSave)
		r.Get("/admin/s3", u.s3Page)
		r.Get("/admin/s3/new", u.s3Page)
		r.Get("/admin/s3/{id}", u.s3Page)
		r.Post("/admin/s3", u.s3Save)
		r.Post("/admin/s3/{id}/inspect", u.s3Action)
		r.Post("/admin/s3/{id}/alerts/enable", u.s3Alerts)
		r.Post("/admin/s3/{id}/alerts/disable", u.s3Alerts)
		r.Post("/admin/s3/{id}/monitor/enable", u.s3Monitoring)
		r.Post("/admin/s3/{id}/monitor/disable", u.s3Monitoring)
		r.Post("/admin/s3/{id}/delete", u.s3Action)
		r.Post("/admin/notifications/email/connection", u.notificationConnectionTest)
		r.Post("/admin/notifications/{channel}/test", u.notificationTest)
		r.Post("/admin/notifications/{channel}/resume", u.notificationResume)
		r.Post("/devices/{id}/binary-backup", u.deviceBinaryBackup)
		r.Post("/devices/{id}/snapshots/{backup}/delete", u.snapshotDelete)
		r.Post("/devices/{id}/binary-backups/{backup}/delete", u.binaryBackupDelete)
		r.Post("/devices/{id}/snapshots/{backup}/protection", u.snapshotProtection)
		r.Post("/devices/{id}/binary-backups/{backup}/protection", u.binaryBackupProtection)
		r.Post("/devices/{id}/check", u.deviceCheck)
		u.registerCertificateInventory(r)
		r.Post("/devices/{id}/doh-check", u.deviceDoHCheck)
		r.Post("/devices/{id}/doh-chain", u.deviceDoHChain)
		r.Post("/devices/{id}/doh-repair", u.deviceDoHRepair)
		r.Post("/devices/{id}/doh-provider", u.deviceDoHProvider)
		r.Post("/devices/{id}/trust-hostkey", u.deviceTrustHostKey)
		r.Post("/devices/{id}/remove", u.deviceRemove)
		r.Post("/devices/{id}/restore", u.deviceRestore)
		r.Get("/devices/{id}/snapshots-fragment", u.deviceSnapshotsFragment)
		r.Get("/devices/{id}/binary-backups-fragment", u.deviceBinaryBackupsFragment)
		r.Get("/snapshots/{id}", u.snapshotPage)
		r.Get("/devices/{id}/update-fragment", u.deviceUpdateFragment)
		r.Get("/devices/{id}/audit-fragment", u.deviceAuditFragment)
		r.Post("/devices/{id}/update-check", u.deviceUpdateCheck)
		r.Post("/devices/{id}/update", u.deviceUpdate)
		r.Post("/devices/{id}/channel-transition", u.deviceChannelTransition)
		r.Post("/devices/{id}/wg-peers", u.wgAddPeer)
		r.Post("/devices/{id}/wg-peers/{peerID}/toggle", u.wgTogglePeer)
		r.Post("/devices/{id}/wg-peers/{peerID}/remove", u.wgRemovePeer)
		r.Get("/diff", u.diffPage)
		r.Get("/diff/snap-options", u.diffSnapOptions)
		r.Get("/changes", u.changes)
		r.Get("/changes/{id}", u.changePage)
		r.Get("/changes/{id}/devices-fragment", u.changeDevicesFragment)
		r.Post("/changes", u.changeCreate)
		r.Post("/changes/{id}/preview", u.changePreview)
		r.Post("/changes/{id}/apply", u.changeApply)
		r.Post("/changes/{id}/rollback", u.changeRollback)
		r.Get("/campaigns", u.campaigns)
		r.Get("/campaigns/{id}", u.campaignPage)
		r.Get("/campaigns/{id}/devices-fragment", u.campaignDevicesFragment)
		r.Post("/campaigns", u.campaignCreate)
		r.Post("/campaigns/{id}/run", u.campaignRun)
		r.Post("/campaigns/{id}/abort", u.campaignAbort)
		r.Post("/campaigns/{id}/resume", u.campaignResume)
		r.Get("/external-copies", u.copyPage)
		r.Get("/external-copies/history", u.copyPage)
		r.Get("/external-copies/new", u.copyEditor)
		r.Post("/external-copies/new", u.copyEditor)
		r.Get("/external-copies/{id}", u.copyEditor)
		r.Post("/external-copies/{id}", u.copyEditor)
		r.Get("/external-copies/{id}/targets", u.copyTargets)
		r.Post("/external-copies/{id}/targets", u.copyTargets)
		r.Post("/external-copies/{id}/{action}", u.copyAction)
		r.Get("/external-copies/runs/{id}", u.copyRun)
		r.Post("/external-copies/runs/{id}/{action}", u.copyRun)
		r.Get("/jobs", u.jobsPage)
		r.Get("/jobs/runs/{id}", u.jobRunPage)
		r.Get("/runs-fragment", u.runsFragment)
		r.Get("/backup-coverage-fragment", u.backupCoverageFragment)
		r.Post("/jobs", u.jobCreate)
		r.Post("/jobs/report", u.reportCreate)
		r.Get("/jobs/{id}/edit", u.jobEdit)
		r.Post("/jobs/{id}/edit", u.jobEdit)
		r.Post("/jobs/{id}/run", u.jobRun)
		r.Post("/jobs/{id}/toggle", u.jobToggle)
		r.Post("/jobs/{id}/delete", u.jobDelete)
		r.Get("/firewall", u.firewallPage)
		r.Get("/firewall/cell", u.firewallCell)
		r.Get("/firewall/simulate", u.firewallSimulate)
		r.Post("/firewall/import", u.firewallImport)
		r.Get("/firewall/zones/{name}", u.firewallZonePage)
		r.Post("/firewall/zones/{name}/bind", u.firewallBind)
		r.Post("/firewall/zones/{name}/unbind", u.firewallUnbind)
		r.Get("/firewall/groups/{name}", u.firewallGroupPage)
		r.Post("/firewall/groups/{name}/members", u.firewallAddMember)
		r.Post("/firewall/groups/{name}/members/remove", u.firewallRemoveMember)
		r.Get("/firewall/revisions/{id}", u.firewallRevisionPage)
		r.Get("/firewall/devices/{id}/drift-fragment", u.firewallDeviceDrift)
		r.Post("/firewall/devices/{id}/plan", u.firewallPlan)
		r.Get("/account", u.accountPage)
		r.Post("/account/password", u.accountPassword)
		r.Post("/account/totp/enroll", u.accountTOTPEnroll)
		r.Post("/account/totp/confirm", u.accountTOTPConfirm)
		r.Post("/account/totp/disable", u.accountTOTPDisable)
		r.Post("/account/recovery/regen", u.accountRecoveryRegen)
		r.Post("/account/sessions/revoke", u.accountSessionRevoke)
		r.Post("/account/passkeys/begin", u.passkeyRegisterBegin)
		r.Post("/account/passkeys/finish", u.passkeyRegisterFinish)
		r.Post("/account/security-keys/begin", u.securityKeyRegisterBegin)
		r.Post("/account/security-keys/finish", u.securityKeyRegisterFinish)
		// Rename/delete serve both kinds — one credential table.
		r.Post("/account/passkeys/{id}/rename", u.passkeyRename)
		r.Post("/account/passkeys/{id}/delete", u.passkeyDelete)
		r.Get("/audit", u.auditPage)
		r.Get("/admin", u.adminPage)
		r.Post("/admin/instance", u.instanceURLSave)
		r.Get("/admin/tls/download", u.tlsDownload)
		r.Post("/admin/tls/confirm", u.tlsConfirm)
		r.Get("/admin/upgrade/status", u.upgradeStatus)
		r.Post("/admin/upgrade/source", u.upgradeSourceSave)
		r.Post("/admin/upgrade/check", u.upgradeCheck)
		r.Post("/admin/upgrade/apply", u.upgradeApply)
		r.Get("/admin/retention", u.retentionPage)
		r.Post("/admin/retention", u.retentionSubmit)
		r.Post("/admin/retention/activate", u.retentionActivate)
		r.Post("/admin/retention/legacy", u.retentionLegacy)
		r.Post("/admin/tokens", u.tokenCreate)
		r.Post("/admin/tokens/{name}/revoke", u.tokenRevoke)
		r.Post("/admin/groups", u.groupCreate)
		r.Post("/admin/groups/{id}/delete", u.groupDelete)
		r.Post("/admin/groups/{id}/members", u.groupMembers)
		r.Post("/admin/groups/delete", u.groupDelete)
		r.Post("/admin/groups/{id}/members/remove", u.groupMemberRemove)
		r.Post("/admin/credentials", u.credentialCreate)
		r.Post("/admin/credentials/{id}/rotate", u.credentialRotate)
		r.Post("/admin/credentials/{id}/delete", u.credentialDelete)
	})
	return r
}

func cacheControl(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		next.ServeHTTP(w, r)
	})
}

// SessionCookie is the browser session cookie's name. It lives here, not in
// the api package that sets it, because this package has to recognize it too:
// telling an expired session apart from a first-time visitor is the difference
// between "sign in again" and a confusing lie on someone's first contact with
// the app. api references this constant so the name exists exactly once.
const SessionCookie = "gonetik_session"

type sessKey struct{}

// requireSession gates every page: no session redirects to the login page,
// and non-GET requests must carry the session's CSRF token (htmx attaches it
// from the layout's hx-headers; plain forms post it as a hidden field).
func (u *ui) requireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess, ok := u.Sessions.Resolve(r)
		if !ok {
			// Say "expired" only to someone who actually had a session: a
			// request from the running app (htmx) or one still carrying a
			// session cookie. A first-time visitor typing /ui/ into the address
			// bar never had one, and greeting them with "your session expired"
			// is a small lie that makes the app look broken on first contact.
			dest := "/ui/login"
			if _, hadCookie := r.Cookie(SessionCookie); hadCookie == nil || r.Header.Get("HX-Request") == "true" {
				dest += "?reason=expired"
			}
			// redirectSeeOther, not a bare 303: XHR follows a redirect
			// transparently, so an expired session mid-htmx would return the
			// login page's content block and htmx would swap it into whatever
			// the element targeted — a runs <section>, a <tbody>, the modal.
			// HX-Redirect navigates the whole window instead.
			redirectSeeOther(w, r, dest)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			tok := r.Header.Get("X-CSRF-Token")
			if tok == "" {
				tok = r.FormValue("csrf")
			}
			if subtle.ConstantTimeCompare([]byte(tok), []byte(sess.CSRF)) != 1 {
				http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sessKey{}, sess)))
	})
}

func session(r *http.Request) Session {
	s, _ := r.Context().Value(sessKey{}).(Session)
	return s
}

// Only the Pro composition registers this integration.
var registerEventRoutes func(*ui, chi.Router)

// page is the data every template receives; Data carries the page payload.
type page struct {
	AdminSection string
	Title        string
	Path         string // for nav highlighting
	Actor        string // "user:alice" / "web:<token>" — the audit-log identity
	// Display is the actor without its kind prefix, for the sidebar.
	Display string
	Admin   bool
	CSRF    string
	Version string
	// Assets fingerprints the embedded css/js, for cache-busting their URLs.
	Assets string
	Error  string // rendered as a banner when set
	Flash  string // one-shot success banner, redeemed from the ?flash= token
	Data   any
}

func (u *ui) newPage(r *http.Request, title string, data any) page {
	s := session(r)
	// ?flash= carries an opaque token minted by flashRedirect, not the message
	// itself: the text is held server-side and redeemed here exactly once, so a
	// crafted link cannot put words of an attacker's choosing into a trusted
	// success banner on a genuine page.
	flash, _ := u.flashes.Consume(r.URL.Query().Get("flash"))
	display := s.Actor
	if _, name, found := strings.Cut(s.Actor, ":"); found && name != "" {
		display = name
	}
	section := ""
	if d, ok := data.(adminData); ok {
		section = d.Tab
		title = adminSectionTitle(section)
	} else if strings.HasPrefix(r.URL.Path, "/ui/admin/s3") || strings.HasPrefix(r.URL.Path, "/ui/admin/retention") {
		section = "backups"
	}
	return page{
		AdminSection: section,
		Title:        title, Path: r.URL.Path, Actor: s.Actor, Display: display, Admin: s.IsAdmin(),
		CSRF: s.CSRF, Version: u.Version, Assets: assetVersion, Flash: flash, Data: data,
	}
}

func adminSectionTitle(section string) string {
	switch section {
	case "certificates":
		return "Certificates"
	case "instance":
		return "Instance"
	case "access":
		return "Access & security"
	case "backups":
		return "Backup storage & retention"
	case "notifications":
		return "Notifications"
	default:
		return "Device groups"
	}
}

// sinceAt words how long before now t was, in the largest whole unit.
func sinceAt(now, t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	d := now.Sub(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	}
}

func parseTemplates() (*template.Template, map[string]*template.Template) {
	funcs := template.FuncMap{
		"binaryEdition":     binaryEdition,
		"hasCapability":     hasCapability,
		"jobAvailable":      jobAvailable,
		"osUpdateAvailable": func(d domain.Device) bool { return savedUpdateTab(d, "").OSUpdateAvailable() },
		"prettyJSON":        prettyJSON,
		"copyKinds":         func() []string { return []string{"plain", "sensitive", "binary"} },
		"copyTargetKinds":   func() []string { return []string{"devices", "groups", "tags"} },
		"copyActions": func(enabled bool) []string {
			if enabled {
				return []string{"disable", "run"}
			}
			return []string{"enable", "run"}
		},
		"copyRunActions": func() []string { return []string{"cancel", "reconcile"} },
		"copyHasKind": func(d domain.JobDefinition, k string) bool {
			for _, v := range strings.Split(d.Params["kinds"], ",") {
				if v == k {
					return true
				}
			}
			return false
		},

		// hl tokenizes config text for syntax highlighting. It returns data,
		// not markup: the template renders each token's Text through the normal
		// escaping pipeline, so highlighting a config that contains "<script>"
		// cannot inject anything (see syntax.go).
		"hl":               highlight,
		"scheduleTimezone": func() string { return time.Now().Format("MST (UTC-07:00)") },
		"fmtTime": func(t time.Time) string {
			if t.IsZero() {
				return "—"
			}
			return t.Local().Format("2006-01-02 15:04")
		},
		"since":     func(t time.Time) string { return sinceAt(time.Now(), t) },
		"join":      strings.Join,
		"lower":     strings.ToLower,
		"upper":     strings.ToUpper,
		"hasPrefix": strings.HasPrefix,
		// initial is the avatar letter: the first *rune*, uppercased. Slicing
		// the first byte splits a multi-byte name (Cyrillic, CJK, an accent)
		// into a U+FFFD, and an empty name is an out-of-range template error.
		"initial": func(s string) string {
			for _, r := range s {
				return strings.ToUpper(string(r))
			}
			return ""
		},
		// pill maps a state string to a CSS pill class.
		"pill": func(state string) string {
			switch strings.ToLower(state) {
			case "up", "ok", "succeeded", "done", "applied", "rolled_back", "enabled":
				return "pill pill-ok"
			case "unreachable", "failed", "auth_failed", "aborted", "error":
				return "pill pill-bad"
			case "running", "applying", "canary", "rolling", "canary_soak", "installing", "verifying", "pre_backup", "firmware":
				return "pill pill-busy"
			case "paused", "skipped", "pending", "queued", "draft", "previewed", "disabled", "unknown":
				return "pill pill-idle"
			default:
				return "pill pill-idle"
			}
		},
	}
	root := template.New("").Funcs(funcs)
	// Shared layout + partials first.
	root = template.Must(root.ParseFS(assets, "templates/layout.tmpl"))

	for _, module := range assets.modules {
		root = template.Must(root.ParseFS(module, "templates/layout.tmpl"))
	}
	pages := make(map[string]*template.Template)
	sources := append([]fs.FS{baseAssets}, assets.modules...)
	for _, source := range sources {
		pageFiles, err := fs.Glob(source, "templates/pages/*.tmpl")
		if err != nil {
			panic(err)
		}
		for _, f := range pageFiles {
			name := strings.TrimSuffix(strings.TrimPrefix(f, "templates/pages/"), ".tmpl")
			if _, exists := pages[name]; exists {
				panic("duplicate edition page: " + name)
			}
			pages[name] = template.Must(template.Must(root.Clone()).ParseFS(source, f))
		}
	}
	return root, pages
}

// render writes a full page, or just the "content" block for htmx fragment
// requests, so the same handler serves navigation and live refresh.
func (u *ui) render(w http.ResponseWriter, r *http.Request, name string, p page) {
	t, ok := u.pages[name]
	if !ok {
		http.Error(w, "unknown page "+name, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	block := "layout"
	if r != nil && r.Header.Get("HX-Request") == "true" {
		block = "content"
		if r.Method != http.MethodGet {
			// A non-GET full-page render is an action's response: land it in
			// the layout's #page slot so the page replaces itself instead of
			// nesting inside whatever form posted. GETs keep their declared
			// targets (fragment refreshes select into their own containers).
			w.Header().Set("HX-Retarget", "#page")
			w.Header().Set("HX-Reswap", "innerHTML show:window:top")
		}
	}
	if err := t.ExecuteTemplate(w, block, p); err != nil {
		u.Logger.Warn("render failed", "page", name, "error", err)
	}
}

// renderBlock writes one named shared fragment (defined in layout.tmpl).
func (u *ui) renderBlock(w http.ResponseWriter, block string, p page) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := u.root.ExecuteTemplate(w, block, p); err != nil {
		u.Logger.Warn("render failed", "block", block, "error", err)
	}
}

// fail renders a small error banner fragment for htmx requests, or a plain
// error page otherwise. Handlers use it for validation and engine errors.
func (u *ui) fail(w http.ResponseWriter, r *http.Request, code int, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if r.Header.Get("HX-Request") == "true" {
		// Retarget to the shared banner slot so errors land visibly wherever the
		// request originated. Scrolling that slot into view is app.js's job
		// (revealFlash): htmx's own `show:` modifier does not reliably fire for
		// these, and a banner below the fold says nothing to the person who
		// pressed the button.
		w.Header().Set("HX-Retarget", "#flash")
		w.Header().Set("HX-Reswap", "innerHTML")
		w.WriteHeader(code)
		fmt.Fprintf(w, `<div class="banner banner-error">%s</div>`, template.HTMLEscapeString(msg))
		return
	}
	http.Error(w, msg, code)
}

// redirectSeeOther sends the browser (or htmx) to a fresh GET of path.
func redirectSeeOther(w http.ResponseWriter, r *http.Request, path string) {
	if r.Header.Get("HX-Request") == "true" {
		w.Header().Set("HX-Redirect", path)
		w.WriteHeader(http.StatusOK)
		return
	}
	http.Redirect(w, r, path, http.StatusSeeOther)
}

// pathID parses the {id} chi param.
func pathID(r *http.Request) (int64, error) {
	var id int64
	_, err := fmt.Sscanf(chi.URLParam(r, "id"), "%d", &id)
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("invalid id")
	}
	return id, nil
}

// needEngine guards actions that require a running engine.
func (u *ui) needEngine(w http.ResponseWriter, r *http.Request) bool {
	if u.Engine == nil {
		u.fail(w, r, http.StatusServiceUnavailable, "engine not running")
		return false
	}
	return true
}

// needAdmin guards mutating actions: the session must carry the admin scope.
func (u *ui) needAdmin(w http.ResponseWriter, r *http.Request) bool {
	if !session(r).IsAdmin() {
		u.fail(w, r, http.StatusForbidden, "your session's token lacks the admin scope")
		return false
	}
	return true
}
