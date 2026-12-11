package notify

import (
	"errors"
	"net/mail"
	"strings"
)

// ReportRecipients accepts bare mailboxes only, rejecting header injection and
// duplicates before any relay connection. A report is one SMTP transaction.
func ReportRecipients(value string) ([]string, error) {
	parts := strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == '\n' })
	if len(parts) == 0 || len(parts) > 10 {
		return nil, errors.New("choose between one and ten report recipients")
	}
	seen := make(map[string]bool)
	for i, p := range parts {
		p = strings.TrimSpace(p)
		if !ValidMailbox(p) || seen[p] {
			return nil, errors.New("report recipients must be distinct bare email addresses")
		}
		seen[p], parts[i] = true, p
	}
	return parts, nil
}

func ValidMailbox(value string) bool {
	if len(value) > 254 || strings.IndexFunc(value, func(r rune) bool { return r < 33 || r > 126 }) >= 0 {
		return false
	}
	parsed, err := mail.ParseAddress(value)
	return err == nil && parsed.Name == "" && parsed.Address == value
}
