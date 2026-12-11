package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	passwd "github.com/BlackVS/gonetik/deps/gosec2fa/password"
)

func userCmd(cfgPath *string) *cobra.Command {
	user := &cobra.Command{Use: "user", Short: "Manage web UI user accounts"}

	var role, password string
	var passwordStdin bool
	add := &cobra.Command{
		Use:   "add <username>",
		Short: "Create a web UI user (the first user makes password login the default)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, st, _, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			pw, err := readPassword(password, passwordStdin)
			if err != nil {
				return err
			}
			phc, err := passwd.Hash(pw)
			if err != nil {
				return err
			}
			if _, err := st.CreateUser(cmd.Context(), args[0], phc, role); err != nil {
				return err
			}
			audit(cmd.Context(), st, "user.create", 0, map[string]any{"username": args[0], "role": role})
			fmt.Printf("user %s created (role %s)\n", args[0], role)
			return nil
		},
	}
	add.Flags().StringVar(&role, "role", "read", "role: read or admin")
	add.Flags().StringVar(&password, "password", "", "initial password (prefer --password-stdin)")
	add.Flags().BoolVar(&passwordStdin, "password-stdin", false, "read the password from stdin")

	list := &cobra.Command{
		Use:   "list",
		Short: "List web UI users",
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, st, _, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			users, err := st.ListUsers(cmd.Context())
			if err != nil {
				return err
			}
			for _, u := range users {
				state := ""
				if u.Disabled {
					state = " (DISABLED)"
				}
				last := "never"
				if !u.LastLogin.IsZero() {
					last = u.LastLogin.Local().Format("2006-01-02 15:04")
				}
				twofa := "no"
				if _, confirmed, _, err := st.UserTOTP(cmd.Context(), u.ID); err == nil && confirmed {
					twofa = "totp"
				}
				if n, err := st.CountPasskeys(cmd.Context(), u.ID); err == nil && n > 0 {
					if twofa == "no" {
						twofa = "passkey"
					} else {
						twofa += "+passkey"
					}
				}
				fmt.Printf("%-20s role=%-6s 2fa=%-13s last-login=%s%s\n", u.Username, u.Role, twofa, last, state)
			}
			return nil
		},
	}

	remove := &cobra.Command{
		Use:   "remove <username>",
		Short: "Delete a web UI user",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, st, _, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			if err := st.DeleteUser(cmd.Context(), args[0]); err != nil {
				return err
			}
			audit(cmd.Context(), st, "user.remove", 0, map[string]any{"username": args[0]})
			fmt.Printf("user %s removed\n", args[0])
			return nil
		},
	}

	var newPassword string
	var newPasswordStdin bool
	setPassword := &cobra.Command{
		Use:   "set-password <username>",
		Short: "Replace a user's password (live sessions are logged out)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, st, _, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			pw, err := readPassword(newPassword, newPasswordStdin)
			if err != nil {
				return err
			}
			phc, err := passwd.Hash(pw)
			if err != nil {
				return err
			}
			if err := st.SetUserPassword(cmd.Context(), args[0], phc); err != nil {
				return err
			}
			audit(cmd.Context(), st, "user.set-password", 0, map[string]any{"username": args[0]})
			fmt.Printf("password for %s updated\n", args[0])
			return nil
		},
	}
	setPassword.Flags().StringVar(&newPassword, "password", "", "new password (prefer --password-stdin)")
	setPassword.Flags().BoolVar(&newPasswordStdin, "password-stdin", false, "read the password from stdin")

	var setRoleVal string
	setRole := &cobra.Command{
		Use:   "set-role <username>",
		Short: "Change a user's role (live sessions are logged out)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, st, _, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			if err := st.SetUserRole(cmd.Context(), args[0], setRoleVal); err != nil {
				return err
			}
			audit(cmd.Context(), st, "user.set-role", 0, map[string]any{"username": args[0], "role": setRoleVal})
			fmt.Printf("user %s role set to %s\n", args[0], setRoleVal)
			return nil
		},
	}
	setRole.Flags().StringVar(&setRoleVal, "role", "read", "role: read or admin")

	disable := &cobra.Command{
		Use:   "disable <username>",
		Short: "Block a user from logging in (live sessions are logged out)",
		Args:  cobra.ExactArgs(1),
		RunE:  userToggle(cfgPath, true),
	}
	enable := &cobra.Command{
		Use:   "enable <username>",
		Short: "Re-allow a disabled user to log in",
		Args:  cobra.ExactArgs(1),
		RunE:  userToggle(cfgPath, false),
	}

	var alsoPasskeys bool
	reset2FA := &cobra.Command{
		Use:   "reset-2fa <username>",
		Short: "Clear a user's second factor and recovery codes (lockout recovery)",
		Long: "Clears the enrolled authenticator and recovery codes, logging the user out\n" +
			"everywhere. This is the escape hatch when an administrator loses both their\n" +
			"authenticator and their recovery codes: run it on the host. If auth.require_2fa\n" +
			"covers the user, they enroll again at the next login.\n\n" +
			"Passkeys are kept unless --passkeys is given (a user who still holds a working\n" +
			"passkey is not locked out and does not need this).",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, st, _, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			u, err := st.UserByName(cmd.Context(), args[0])
			if err != nil {
				return fmt.Errorf("no user named %q", args[0])
			}
			if err := st.ClearUserTOTP(cmd.Context(), u.ID); err != nil {
				return err
			}
			msg := "second factor cleared"
			if alsoPasskeys {
				if err := st.DeleteUserPasskeys(cmd.Context(), u.ID); err != nil {
					return err
				}
				msg = "second factor and passkeys cleared"
			}
			audit(cmd.Context(), st, "user.reset-2fa", 0,
				map[string]any{"username": args[0], "passkeys": alsoPasskeys})
			fmt.Printf("%s for %s\n", msg, args[0])
			return nil
		},
	}
	reset2FA.Flags().BoolVar(&alsoPasskeys, "passkeys", false, "also remove the user's registered passkeys")

	user.AddCommand(add, list, remove, setPassword, setRole, disable, enable, reset2FA)
	return user
}

func userToggle(cfgPath *string, disabled bool) func(*cobra.Command, []string) error {
	return func(cmd *cobra.Command, args []string) error {
		_, st, _, err := open(*cfgPath)
		if err != nil {
			return err
		}
		defer st.Close()
		if err := st.SetUserDisabled(cmd.Context(), args[0], disabled); err != nil {
			return err
		}
		action, msg := "user.enable", "enabled"
		if disabled {
			action, msg = "user.disable", "disabled"
		}
		audit(cmd.Context(), st, action, 0, map[string]any{"username": args[0]})
		fmt.Printf("user %s %s\n", args[0], msg)
		return nil
	}
}

// minPasswordLen matches what the web UI's change-password form enforces, so
// an account cannot be created weaker than the user could later set it.
const minPasswordLen = 8

// readPassword resolves the password flags: an explicit --password wins,
// --password-stdin reads one line (for scripts and secret managers).
func readPassword(flag string, stdin bool) (string, error) {
	pw := flag
	if pw == "" {
		if !stdin {
			return "", fmt.Errorf("pass --password or --password-stdin")
		}
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && line == "" {
			return "", fmt.Errorf("reading password from stdin: %w", err)
		}
		pw = strings.TrimRight(line, "\r\n")
	}
	if len(pw) < minPasswordLen {
		return "", fmt.Errorf("password must be at least %d characters", minPasswordLen)
	}
	return pw, nil
}
