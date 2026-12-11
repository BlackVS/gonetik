//go:build !gonetik_home && !gonetik_pro

package edition

func Current() Root { return Root{Name: "community"} }
