//go:build !gonetik_pro

package jobs

const DNSProbeLimit = 1
const ForwarderSchedules = false

func (e *Engine) registerForwarderTask() {}
