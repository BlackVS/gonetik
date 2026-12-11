//go:build !linux

package main

import (
	"context"
	"errors"
	"io"
)

func installPlatform() error                                              { return errors.New("gonetik install supports Linux with systemd only") }
func installPreflight(*installPlan) error                                 { return installPlatform() }
func applyInstall(context.Context, *installPlan, []byte, io.Writer) error { return installPlatform() }
