package api

// flowStore adapts the sqlite store to the gosec2fa authflow and webauthnx
// store interfaces. User ids cross the boundary as their decimal string
// form — which is also what keeps the sealed-TOTP AAD contract intact:
// authflow builds AAD("user-totp", id) = "user-totp:42", byte-identical to
// the pre-adoption secret.UserTOTPAAD(42).

import (
	"context"
	"database/sql"
	"errors"
	"strconv"

	"github.com/BlackVS/gonetik/internal/authflow"

	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

func flowID(id int64) string { return strconv.FormatInt(id, 10) }

// parseFlowID reverses flowID. The flow only hands back ids this package
// minted, so a parse failure means corrupted pending state — the zero id
// safely resolves to no user.
func parseFlowID(s string) int64 {
	n, _ := strconv.ParseInt(s, 10, 64)
	return n
}

type flowStore struct{ st *sqlite.Store }

func flowUser(u sqlite.User) authflow.User {
	return authflow.User{ID: flowID(u.ID), Name: u.Username, Disabled: u.Disabled, Admin: u.Role == "admin"}
}

// --- authflow.UserStore + PasswordRehasher ---

func (f flowStore) UserByName(ctx context.Context, name string) (authflow.User, error) {
	u, err := f.st.UserByName(ctx, name)
	if err != nil {
		return authflow.User{}, authflow.ErrNotFound
	}
	return flowUser(u), nil
}

func (f flowStore) UserByID(ctx context.Context, id string) (authflow.User, error) {
	u, err := f.st.UserByID(ctx, parseFlowID(id))
	if err != nil {
		return authflow.User{}, authflow.ErrNotFound
	}
	return flowUser(u), nil
}

func (f flowStore) PasswordHash(ctx context.Context, id string) (string, error) {
	u, err := f.st.UserByID(ctx, parseFlowID(id))
	if err != nil {
		return "", authflow.ErrNotFound
	}
	return u.PasswordHash, nil
}

func (f flowStore) SetPasswordHash(ctx context.Context, id, phc string) error {
	return f.st.RehashUserPassword(ctx, parseFlowID(id), phc)
}

// UserWithPasswordHash is the authflow.PasswordReader fast path: the users
// row already carries the hash, so PasswordLogin costs one read, not two.
// Only a genuinely absent user maps to ErrNotFound; a real storage failure
// is propagated so the flow reports "storage error" rather than burning the
// IP's budget and auditing a phantom bad login for an infra hiccup.
func (f flowStore) UserWithPasswordHash(ctx context.Context, name string) (authflow.User, string, error) {
	u, err := f.st.UserByName(ctx, name)
	if errors.Is(err, sql.ErrNoRows) {
		return authflow.User{}, "", authflow.ErrNotFound
	}
	if err != nil {
		return authflow.User{}, "", err
	}
	return flowUser(u), u.PasswordHash, nil
}

// --- authflow.TOTPStore ---
// gonetik's schema has no per-credential params columns: every credential was
// and is minted with gonetik's fixed policy (totpParams), so reads re-attach
// those explicit params — never the module's zero-value default — and writes
// persist nothing extra.

func (f flowStore) TOTP(ctx context.Context, userID string) (authflow.TOTPCredential, bool, error) {
	sealed, confirmed, lastStep, err := f.st.UserTOTP(ctx, parseFlowID(userID))
	if err != nil {
		return authflow.TOTPCredential{}, false, err
	}
	if len(sealed) == 0 {
		return authflow.TOTPCredential{}, false, nil
	}
	return authflow.TOTPCredential{Sealed: sealed, Params: totpParams, Confirmed: confirmed, LastStep: lastStep}, true, nil
}

func (f flowStore) SetTOTP(ctx context.Context, userID string, c authflow.TOTPCredential) error {
	id := parseFlowID(userID)
	if err := f.st.SetUserTOTP(ctx, id, c.Sealed); err != nil {
		return err
	}
	if !c.Confirmed {
		return nil
	}
	if err := f.st.ConfirmUserTOTP(ctx, id); err != nil {
		return err
	}
	if c.LastStep > 0 {
		return f.st.SetTOTPLastStep(ctx, id, c.LastStep)
	}
	return nil
}

func (f flowStore) SetTOTPLastStep(ctx context.Context, userID string, step int64) error {
	return f.st.SetTOTPLastStep(ctx, parseFlowID(userID), step)
}

// DeleteTOTP maps to ClearUserTOTP, which also drops the recovery codes —
// the flow's DisableTOTP clears them again via ReplaceRecoveryCodes(nil),
// which is a harmless no-op at that point.
func (f flowStore) DeleteTOTP(ctx context.Context, userID string) error {
	return f.st.ClearUserTOTP(ctx, parseFlowID(userID))
}

// --- authflow.RecoveryStore ---

func (f flowStore) ReplaceRecoveryCodes(ctx context.Context, userID string, hashes []string) error {
	return f.st.ReplaceRecoveryCodes(ctx, parseFlowID(userID), hashes)
}

func (f flowStore) ConsumeRecoveryCode(ctx context.Context, userID, hash string) (bool, error) {
	return f.st.ConsumeRecoveryCode(ctx, parseFlowID(userID), hash)
}

func (f flowStore) CountRecoveryCodes(ctx context.Context, userID string) (int, error) {
	return f.st.CountRecoveryCodes(ctx, parseFlowID(userID))
}

// EnrolledKeys reads both credential profiles without activating their module.
func (f flowStore) EnrolledKeys(ctx context.Context, id string) (regular, hardware bool, err error) {
	keys, err := f.st.ListPasskeys(ctx, parseFlowID(id))
	if err != nil {
		return false, false, err
	}
	for _, key := range keys {
		if key.SecondFactorOnly {
			hardware = true
		} else {
			regular = true
		}
	}
	return regular, hardware, nil
}
