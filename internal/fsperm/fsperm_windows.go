//go:build windows

package fsperm

import (
	"fmt"
	"os/exec"
	"os/user"
)

// restrictToOwner uses icacls (present on every Windows install since Vista)
// to reset dir's own ACL: drop inherited entries and grant full control to
// only the account this process is running as (whatever that is — an
// interactive user or a service account), with inheritance flags so new
// files and subdirectories created under it later pick up the same
// restriction automatically. This is the Windows equivalent of chmod 0700
// plus "only the owner, nobody else" — an administrator can still take
// ownership to recover access, same as root can on POSIX.
//
// Deliberately NOT recursive (no /T): re-running /inheritance:r against an
// existing tree on every startup — verified empirically — can strip an
// already-hardened child file down to an empty DACL (a hard lockout, worse
// than doing nothing) rather than cleanly reapplying the same ACE. Hardening
// only the directory is safe to repeat on every startup; anything created
// under it afterward inherits the restriction from a clean parent ACE. Files
// that already existed before this hardening was introduced are not
// retroactively tightened.
func restrictToOwner(dir string) error {
	u, err := user.Current()
	if err != nil {
		return fmt.Errorf("resolve current user: %w", err)
	}
	cmd := exec.Command("icacls", dir,
		"/inheritance:r",
		"/grant:r", u.Username+":(OI)(CI)F",
		"/Q")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("icacls %s: %w: %s", dir, err, out)
	}
	return nil
}
