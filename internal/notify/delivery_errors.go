package notify

import (
	"errors"
	"time"
)

type SMTPMode string

const (
	SMTPImplicitTLS SMTPMode = "tls"
	SMTPSTARTTLS    SMTPMode = "starttls"
	SMTPPlain       SMTPMode = "plain"
)

// ErrEmailAcceptanceUnknown means the final DATA response was not conclusive.
// The relay may have accepted the message; retrying can produce a duplicate.
var ErrEmailAcceptanceUnknown = errors.New("email acceptance is unknown; relay may have accepted the message")

type TelegramFailureKind string

const (
	TelegramPermanent   TelegramFailureKind = "permanent"
	TelegramTransient   TelegramFailureKind = "transient"
	TelegramRateLimited TelegramFailureKind = "rate_limited"
)

// TelegramFailure contains only sanitized delivery metadata. A zero RetryAfter
// means no usable hint, not permission to retry immediately. Scheduling belongs
// to the delivery layer; a transient error does not prove non-delivery.
type TelegramFailure struct {
	Kind       TelegramFailureKind
	RetryAfter time.Duration // accepted integer hints: 1 second through 24 hours
}

func (e *TelegramFailure) Error() string {
	switch e.Kind {
	case TelegramPermanent:
		return "telegram delivery failed permanently; check configuration and access"
	case TelegramRateLimited:
		return "telegram delivery rate limited"
	default:
		return "telegram delivery failed temporarily; outcome may be unknown"
	}
}
