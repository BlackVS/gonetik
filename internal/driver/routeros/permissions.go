package routeros

import (
	"context"
	"fmt"
	"strings"

	"github.com/BlackVS/gonetik/deps/gotik-core/roscmd"
)

// The dedicated local account's group defines its RouterOS permissions.
// A missing local account (including RADIUS), unreadable group or malformed
// response is unknown and the caller must choose manual activation.
func (s *session) RebootPermitted(ctx context.Context) (bool, error) {
	if s.username == "" {
		return false, fmt.Errorf("authenticated username unavailable")
	}
	user, err := roscmd.Quote(s.username)
	if err != nil {
		return false, err
	}
	out, err := s.runner.Run(ctx, ":put [/user/group/get [/user/get [find where name="+user+"] group] policy]")
	if err != nil {
		return false, fmt.Errorf("could not read account reboot permission")
	}
	allowed := false
	// RouterOS :put serializes this policy array with semicolons; accept
	// comma-delimited print-style policy fixtures as well.
	tokens := strings.FieldsFunc(strings.TrimSpace(out), func(r rune) bool { return r == ';' || r == ',' })
	if len(tokens) == 0 || strings.TrimSpace(out) == "" {
		return false, fmt.Errorf("empty account policy")
	}
	for _, token := range tokens {
		token = strings.TrimSpace(token)
		name := strings.TrimPrefix(token, "!")
		switch name {
		case "local", "telnet", "ssh", "ftp", "reboot", "read", "write", "policy", "test", "winbox", "password", "web", "sniff", "sensitive", "api", "romon", "rest-api":
		default:
			return false, fmt.Errorf("account policy could not be interpreted")
		}
		if token == "!reboot" {
			return false, nil
		}
		if token == "reboot" {
			allowed = true
		}
	}
	return allowed, nil
}
