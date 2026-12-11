// Package edition is the compile-time composition root. The default build is
// Community; gonetik_home and gonetik_pro select the private compositions.
// This package has no activation or subscription input.
package edition

import (
	"github.com/BlackVS/gonetik/internal/authflow"
	"github.com/BlackVS/gonetik/internal/capability"
	"github.com/BlackVS/gonetik/internal/jobs"
	"github.com/BlackVS/gonetik/internal/notify"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"time"
)

type Root struct {
	Name          string
	Capabilities  capability.Set
	Notifications notify.Registry
	Passkeys      func(string, string, time.Duration, *sqlite.Store) (authflow.PasskeyService, error)
	configure     func(*jobs.Engine)
}

// Configure runs once before admission or workers can start. It never discovers
// plugins or changes local capabilities in response to subscription state.
func (r Root) Configure(e *jobs.Engine) {
	e.Capabilities = r.Capabilities
	e.NotificationAdapters = r.Notifications
	if r.configure != nil {
		r.configure(e)
	}
}
