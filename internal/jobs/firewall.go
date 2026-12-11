package jobs

import (
	"github.com/BlackVS/gonetik/internal/capability"
	"github.com/BlackVS/gonetik/internal/changeops"
	"github.com/BlackVS/gonetik/internal/firewallops"
)

const FirewallDeadMan = changeops.FirewallDeadMan

func (e *Engine) FirewallRuntime() firewallops.Runtime {
	return firewallops.Runtime{Store: e.Store, Logger: e.Logger, Require: func() error { return e.Capabilities.Require(capability.Firewall) },
		BackupDevice: e.BackupDevice, LatestCanonicalSnapshot: e.latestCanonicalSnapshot}
}
