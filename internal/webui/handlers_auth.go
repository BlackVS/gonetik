package webui

import (
	"html/template"
	"net"
	"net/http"
)

// ClientIP is the client address recorded on sessions, rate-limiter keys and
// audit events — the one definition the UI and the api layer share, so "the
// caller IP" means the same thing across the whole audit trail. It is the
// TCP peer only: X-Forwarded-For is untrusted input without a trusted-proxy
// list to vet it, and no such config exists, so behind a reverse proxy
// (docs/deploy.md) audit entries carry the proxy's address.
func ClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// loginStep identifies one screen of the step-based login flow. A second
// factor (TOTP) or a passkey challenge slots in as another step constant
// plus a login-step-* template block — additive, not a redesign of the flow.
type loginStep string

const (
	loginStepToken         loginStep = "token"
	loginStepPassword      loginStep = "password"
	loginStepTOTP          loginStep = "totp"
	loginStepPasskey       loginStep = "passkey"
	loginStepRecovery      loginStep = "recovery"
	loginStepEnroll        loginStep = "enroll"
	loginStepRecoveryCodes loginStep = "recovery-codes"
)

type loginData struct {
	Step     loginStep
	Error    string
	HasUsers bool
	// Second-factor steps carry the one-shot pending handle in a hidden
	// field; it is not a cookie and grants no authority on its own.
	Pending  string
	Passkeys bool
	// Recovery gates the "use a recovery code" links. Codes are only minted at
	// TOTP enrollment, so a passkey-only user has none — offering the link sends
	// them to a form nothing can satisfy while each try burns their attempt cap.
	Recovery      bool
	EnrollQR      template.URL // data: URI of the otpauth QR
	EnrollKey     string       // base32 seed, for manual entry
	RecoveryCodes []string
}

// renderLoginStep renders one login step; htmx requests get just the card
// (via render's content-block path), plain posts the full page.
func (u *ui) renderLoginStep(w http.ResponseWriter, r *http.Request, step loginStep, errMsg string) {
	u.renderLogin(w, r, loginData{Step: step, Error: errMsg})
}

// loginReasons are the only messages the login page will show. The account
// page signs the user out for a password change or a disabled second factor and
// has to explain why — but the login page is unauthenticated, so a free-text
// ?flash= would let anyone put arbitrary words inside a trusted success banner
// on the genuine sign-in page ("Your session expired, re-enter your
// password…"). It is escaped, so not XSS — it is a clean phishing primitive.
// A fixed string keyed by a known reason has the same utility and no reflection.
var loginReasons = map[string]string{
	"password-changed": "Password changed — sign in again.",
	"2fa-disabled":     "Two-factor authentication turned off — sign in again.",
	"expired":          "Your session expired — sign in again.",
}

func (u *ui) renderLogin(w http.ResponseWriter, r *http.Request, d loginData) {
	d.HasUsers = u.Sessions.HasUsers(r.Context())
	p := u.newPage(r, "Log in", d)
	p.Flash = loginReasons[r.URL.Query().Get("reason")] // never the raw ?flash=
	u.render(w, r, "login", p)
}

func (u *ui) loginPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := u.Sessions.Resolve(r); ok {
		http.Redirect(w, r, "/ui/", http.StatusSeeOther)
		return
	}
	// Password is the default once accounts exist; token remains the
	// bootstrap path (fresh install / upgrade with no users yet) and stays
	// reachable via ?step=token.
	step := loginStepPassword
	if r.URL.Query().Get("step") == "token" || !u.Sessions.HasUsers(r.Context()) {
		step = loginStepToken
	}
	u.renderLoginStep(w, r, step, "")
}

// loginPasswordSubmit is the user-account first factor. Like loginSubmit it
// is a plain form post (no session yet, so no CSRF).
func (u *ui) loginPasswordSubmit(w http.ResponseWriter, r *http.Request) {
	username := r.FormValue("username")
	password := r.FormValue("password")
	if username == "" || password == "" {
		u.renderLoginStep(w, r, loginStepPassword, "enter username and password")
		return
	}
	res, err := u.Sessions.LoginPassword(r.Context(), username, password, ClientIP(r))
	if err != nil {
		u.renderLoginStep(w, r, loginStepPassword, err.Error())
		return
	}
	u.finishLogin(w, r, res)
}

// finishLogin routes a LoginResult: a cookie completes the login, a pending
// handle advances to the outstanding second-factor step.
func (u *ui) finishLogin(w http.ResponseWriter, r *http.Request, res LoginResult) {
	u.finishLoginErr(w, r, res, "")
}

func (u *ui) finishLoginErr(w http.ResponseWriter, r *http.Request, res LoginResult, errMsg string) {
	if res.Cookie != nil {
		http.SetCookie(w, res.Cookie)
		redirectSeeOther(w, r, "/ui/")
		return
	}
	if res.Pending == "" {
		u.renderLoginStep(w, r, loginStepPassword, errMsg)
		return
	}
	d := loginData{
		Error: errMsg, Pending: res.Pending, Passkeys: res.Passkeys,
		Recovery: res.Recovery, EnrollKey: res.EnrollKey,
	}
	switch {
	case res.MustEnroll:
		d.Step = loginStepEnroll
		d.EnrollQR = qrDataURI(res.EnrollURL) // same QR renderer as WireGuard configs
	case !res.TOTP && res.Passkeys:
		// Nothing to type: this user's only second factor is a passkey.
		d.Step = loginStepPasskey
	case !res.TOTP && res.Recovery:
		d.Step = loginStepRecovery
	default:
		d.Step = loginStepTOTP
	}
	u.renderLogin(w, r, d)
}

// loginTOTP verifies an authenticator code against the pending login.
func (u *ui) loginTOTP(w http.ResponseWriter, r *http.Request) {
	res, err := u.Sessions.VerifyTOTP(r.Context(), r.FormValue("pending"), r.FormValue("code"), ClientIP(r))
	u.afterSecondFactor(w, r, res, err)
}

// loginRecovery redeems a single-use recovery code.
func (u *ui) loginRecovery(w http.ResponseWriter, r *http.Request) {
	res, err := u.Sessions.VerifyRecovery(r.Context(), r.FormValue("pending"), r.FormValue("code"), ClientIP(r))
	if err != nil && res.Pending != "" {
		// Wrong code: stay on the recovery step rather than bouncing to TOTP.
		u.renderLogin(w, r, loginData{Step: loginStepRecovery, Error: err.Error(), Pending: res.Pending})
		return
	}
	u.afterSecondFactor(w, r, res, err)
}

// loginRecoveryStep switches a pending login from the code step to the
// recovery-code step (no verification, just a different form).
func (u *ui) loginRecoveryStep(w http.ResponseWriter, r *http.Request) {
	pending := r.FormValue("pending")
	if pending == "" {
		u.renderLoginStep(w, r, loginStepPassword, "this login expired; start again")
		return
	}
	u.renderLogin(w, r, loginData{Step: loginStepRecovery, Pending: pending})
}

// loginEnroll confirms forced enrollment and shows the recovery codes once.
// The session cookie is already set at this point: the codes are the last
// screen of the login, not a gate.
func (u *ui) loginEnroll(w http.ResponseWriter, r *http.Request) {
	res, codes, err := u.Sessions.ConfirmEnroll(r.Context(), r.FormValue("pending"), r.FormValue("code"), ClientIP(r))
	if err != nil {
		u.finishLoginErr(w, r, res, err.Error())
		return
	}
	if res.Cookie != nil {
		http.SetCookie(w, res.Cookie)
	}
	u.renderLogin(w, r, loginData{Step: loginStepRecoveryCodes, RecoveryCodes: codes})
}

// afterSecondFactor renders the outcome of a verification attempt.
func (u *ui) afterSecondFactor(w http.ResponseWriter, r *http.Request, res LoginResult, err error) {
	if err != nil {
		u.finishLoginErr(w, r, res, err.Error())
		return
	}
	u.finishLogin(w, r, res)
}

// loginSubmit is a plain form post (no session yet, so no CSRF token — the
// endpoint only creates a session for whoever holds a valid token secret,
// which is not an ambient-authority action a cross-site request could ride).
func (u *ui) loginSubmit(w http.ResponseWriter, r *http.Request) {
	token := r.FormValue("token")
	if token == "" {
		u.renderLoginStep(w, r, loginStepToken, "paste an API token")
		return
	}
	cookie, err := u.Sessions.Login(r.Context(), token, ClientIP(r))
	if err != nil {
		u.renderLoginStep(w, r, loginStepToken, err.Error())
		return
	}
	http.SetCookie(w, cookie)
	redirectSeeOther(w, r, "/ui/")
}

func (u *ui) logout(w http.ResponseWriter, r *http.Request) {
	u.Sessions.Logout(w, r)
	// Logout writes its own JSON body; the redirect header still wins for
	// the browser. Send them to the login page cleanly instead.
	http.Redirect(w, r, "/ui/login", http.StatusSeeOther)
}
