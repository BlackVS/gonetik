package webui

import (
	"errors"
	"fmt"
	"html/template"
	"net/http"

	"github.com/BlackVS/gonetik/internal/store/sqlite"
	passwd "github.com/BlackVS/gonetik/deps/gosec2fa/password"
)

// The account page is the user's own security settings: password, second
// factor, recovery codes and live sessions. Like the admin page it calls the
// Store and the engine's secret box directly.

type accountData struct {
	User          sqlite.User
	TOTPEnrolled  bool
	RecoveryLeft  int
	Passkeys      []sqlite.Passkey
	Sessions      []SessionInfo
	EnrollQR      template.URL // set while an enrollment is staged
	EnrollKey     string       // base32 seed for manual entry
	EnrollPending bool         // an unconfirmed seed is staged
	RecoveryCodes []string     // shown once, right after (re)generation
	TokenSession  bool         // API-token session: user features unavailable
}

func (u *ui) accountPage(w http.ResponseWriter, r *http.Request) {
	u.renderAccount(w, r, accountData{})
}

// renderAccount fills the page data around whatever one-shot extras (a
// staged enrollment, freshly minted recovery codes) the caller passes in.
// Account actions post from several places — a panel form, a confirm dialog
// that targets #modal — and every one re-renders this whole page; render()
// retargets any non-GET htmx render to the layout's #page slot, so the page
// replaces itself instead of nesting inside whatever posted.
func (u *ui) renderAccount(w http.ResponseWriter, r *http.Request, d accountData) {
	s := session(r)
	if s.User == "" {
		d.TokenSession = true
		u.render(w, r, "account", u.newPage(r, "Account", d))
		return
	}
	// Action handlers have already loaded the user (accountUser); they hand it
	// over rather than making this re-read it on every action.
	user := d.User
	if user.ID == 0 {
		var err error
		if user, err = u.Store.UserByName(r.Context(), s.User); err != nil {
			u.fail(w, r, http.StatusInternalServerError, "storage error")
			return
		}
	}
	user.PasswordHash = "" // never reaches the template
	d.User = user
	enrolled, err := u.Sessions.TOTPEnrolled(r.Context(), user.ID)
	if err != nil {
		u.fail(w, r, http.StatusInternalServerError, "storage error")
		return
	}
	d.TOTPEnrolled = enrolled
	d.RecoveryLeft, _ = u.Store.CountRecoveryCodes(r.Context(), user.ID)
	d.Passkeys, _ = u.Store.ListPasskeys(r.Context(), user.ID)
	d.Sessions = u.Sessions.ListSessions(user.ID, s.ID)
	u.render(w, r, "account", u.newPage(r, "Account", d))
}

// accountUser resolves the calling user, refusing token sessions (they have
// no account to manage).
func (u *ui) accountUser(w http.ResponseWriter, r *http.Request) (sqlite.User, bool) {
	s := session(r)
	if s.User == "" {
		u.fail(w, r, http.StatusForbidden, "this is an API-token session; log in with a user account")
		return sqlite.User{}, false
	}
	user, err := u.Store.UserByName(r.Context(), s.User)
	if err != nil {
		u.fail(w, r, http.StatusInternalServerError, "storage error")
		return sqlite.User{}, false
	}
	return user, true
}

func (u *ui) accountPassword(w http.ResponseWriter, r *http.Request) {
	user, ok := u.accountUser(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil || len(r.PostForm["new"]) != 1 || len(r.PostForm["confirm"]) != 1 {
		u.fail(w, r, http.StatusBadRequest, "Enter the new password twice.")
		return
	}
	current := r.PostForm.Get("current")
	next := r.PostForm.Get("new")
	if len(next) < 8 {
		u.fail(w, r, http.StatusBadRequest, "the new password must be at least 8 characters")
		return
	}
	if next != r.PostForm.Get("confirm") {
		u.fail(w, r, http.StatusBadRequest, "New passwords do not match. Enter the same password in both fields.")
		return
	}
	valid, _, err := passwd.Verify(user.PasswordHash, current)
	if err != nil || !valid {
		u.fail(w, r, http.StatusForbidden, "current password is wrong")
		return
	}
	phc, err := passwd.Hash(next)
	if err != nil {
		u.fail(w, r, http.StatusInternalServerError, "could not hash the password")
		return
	}
	if err := u.Store.SetUserPassword(r.Context(), user.Username, phc); err != nil {
		u.fail(w, r, http.StatusInternalServerError, "storage error")
		return
	}
	// SetUserPassword bumped the epoch, which would kill this session too, so
	// re-issue nothing: the user is logged out everywhere and logs back in.
	u.audit(r, "auth.password_changed", 0, user.Username)
	u.Sessions.RevokeOtherSessions(user.ID, session(r).ID)
	u.Sessions.Logout(w, r)
	redirectSeeOther(w, r, "/ui/login?reason=password-changed")
}

// accountTOTPEnroll stages a new (unconfirmed) authenticator and shows its
// QR. The flow refuses to overwrite a CONFIRMED one and fails closed on a
// storage error — an accidental re-submit by an enrolled user must never
// silently reset their second factor; turning it off is a deliberate,
// password-checked action.
func (u *ui) accountTOTPEnroll(w http.ResponseWriter, r *http.Request) {
	user, ok := u.accountUser(w, r)
	if !ok {
		return
	}
	key, otpauthURL, err := u.Sessions.StartTOTPEnroll(r.Context(), user.ID, ClientIP(r))
	switch {
	case errors.Is(err, ErrAlreadyEnrolled):
		u.fail(w, r, http.StatusConflict,
			"an authenticator is already enrolled — turn it off first if you want to enroll a new one")
		return
	case err != nil:
		// Fails closed: an unreadable factor must never fall through to
		// staging a seed, which would reset a working second factor.
		u.fail(w, r, http.StatusInternalServerError, "storage error")
		return
	}
	u.renderAccount(w, r, accountData{
		User:          user,
		EnrollPending: true,
		EnrollQR:      qrDataURI(otpauthURL),
		EnrollKey:     key,
	})
}

// accountTOTPConfirm activates a staged authenticator and issues recovery
// codes (shown once).
func (u *ui) accountTOTPConfirm(w http.ResponseWriter, r *http.Request) {
	user, ok := u.accountUser(w, r)
	if !ok {
		return
	}
	codes, err := u.Sessions.ConfirmTOTPEnroll(r.Context(), user.ID, r.FormValue("code"), ClientIP(r))
	switch {
	case errors.Is(err, ErrBadCode), errors.Is(err, ErrEnrollExpired):
		// Expected client errors carry a user-facing message.
		u.fail(w, r, http.StatusBadRequest, err.Error())
		return
	case err != nil:
		// A server fault (storage, sealer): 500, never a 400 that blames the
		// user or leaks internal wording.
		u.fail(w, r, http.StatusInternalServerError, "could not confirm the authenticator")
		return
	}
	// The flow already audited auth.2fa_enrolled; no second row here.
	u.renderAccount(w, r, accountData{User: user, RecoveryCodes: codes})
}

// accountTOTPDisable removes the second factor; the current password is
// required so a hijacked open session cannot silently weaken the account.
//
// The password dialog is the confirmation. Routing it through confirmed() as
// well stacked a second, generic "Please confirm" modal on top — implying the
// password had already been accepted, when in fact it was only checked after
// the second click — and staged the plaintext password in the intents store for
// the round-trip. One dialog, one POST, password checked on it.
func (u *ui) accountTOTPDisable(w http.ResponseWriter, r *http.Request) {
	user, ok := u.accountUser(w, r)
	if !ok {
		return
	}
	valid, _, err := passwd.Verify(user.PasswordHash, r.FormValue("password"))
	if err != nil || !valid {
		u.fail(w, r, http.StatusForbidden, "current password is wrong")
		return
	}
	if err := u.Sessions.DisableTOTP(r.Context(), user.ID, ClientIP(r)); err != nil {
		if errors.Is(err, ErrKeepTOTP) {
			u.fail(w, r, http.StatusConflict, err.Error())
			return
		}
		u.fail(w, r, http.StatusInternalServerError, "storage error")
		return
	}
	// The flow already audited auth.2fa_disabled; no second row here.
	// ClearUserTOTP bumps the epoch, so this session is gone too.
	u.Sessions.Logout(w, r)
	redirectSeeOther(w, r, "/ui/login?reason=2fa-disabled")
}

// accountRecoveryRegen mints a fresh set of recovery codes. Like the disable
// dialog, the page's own #regen-codes dialog is the confirmation — a second
// generic modal on top of it asked the same question twice.
func (u *ui) accountRecoveryRegen(w http.ResponseWriter, r *http.Request) {
	user, ok := u.accountUser(w, r)
	if !ok {
		return
	}
	codes, err := u.Sessions.RegenerateRecovery(r.Context(), user.ID, ClientIP(r))
	if err != nil {
		u.fail(w, r, http.StatusInternalServerError, "could not generate recovery codes")
		return
	}
	// The flow already audited auth.recovery_regenerated; no second row here.
	u.renderAccount(w, r, accountData{User: user, RecoveryCodes: codes})
}

// accountSessionRevoke drops one of the caller's own sessions.
func (u *ui) accountSessionRevoke(w http.ResponseWriter, r *http.Request) {
	user, ok := u.accountUser(w, r)
	if !ok {
		return
	}
	summary := "Revoke login session?"
	if r.FormValue("intent") == "" {
		found := false
		for _, active := range u.Sessions.ListSessions(user.ID, session(r).ID) {
			if active.ID == r.FormValue("session") {
				summary = fmt.Sprintf("Revoke %q's session from %s, created %s?", user.Username, active.IP, active.Created.UTC().Format("2006-01-02 15:04 UTC"))
				found = true
				break
			}
		}
		if !found {
			u.fail(w, r, http.StatusNotFound, "that session is already gone")
			return
		}
	}
	if _, ok := u.confirmed(w, r, "session-revoke", summary, "This ends access for that login session. That browser will need to sign in again."); !ok {
		return
	}
	id := r.FormValue("session")
	if id == session(r).ID {
		u.fail(w, r, http.StatusBadRequest, "that is this session — use log out instead")
		return
	}
	if !u.Sessions.RevokeSession(id, user.ID) {
		u.fail(w, r, http.StatusNotFound, "that session is already gone")
		return
	}
	u.audit(r, "auth.session_revoked", 0, user.Username)
	u.flashRedirect(w, r, "/ui/account", "Session revoked.")
}
