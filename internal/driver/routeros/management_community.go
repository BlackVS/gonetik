//go:build !gonetik_home && !gonetik_pro

package routeros

import "github.com/BlackVS/gonetik/internal/driver"

func managementCapabilities() driver.Capability { return 0 }
