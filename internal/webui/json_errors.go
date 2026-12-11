package webui

import (
	"encoding/json"
	"net/http"
)

func (u *ui) jsonErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// jsonErrPending is jsonErr for a rejected second factor: the attempt consumed
// the one-shot login handle and the server re-minted a fresh one, so it has to
// reach the page. Without it the DOM keeps the spent handle and the next
// attempt — another passkey tap, or the recovery-code form — dies with "this
// login expired", turning one mis-tap into a lost login.
func (u *ui) jsonErrPending(w http.ResponseWriter, code int, msg, pending string) {
	if pending == "" {
		u.jsonErr(w, code, msg)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg, "pending": pending})
}
