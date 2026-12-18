//go:build !linux || (!gonetik_home && !gonetik_pro)

package main

import (
	"context"
	"errors"
	"io"

	"github.com/spf13/cobra"
)

func acmeFlags(*cobra.Command, *installOptions) {}
func renewalCommand(*cobra.Command)             {}
func configureACME(*installPlan) error {
	return errors.New("Let's Encrypt requires Home or Pro on Linux")
}
func acmeWizard(io.Writer, *installOptions) error   { return configureACME(nil) }
func installFallbackPolicy() error                  { return nil }
func automaticFallback() (bool, error)              { return false, nil }
func issueACME(context.Context, *installPlan) error { return configureACME(nil) }
func restoreACME(*installPlan, string) error        { return configureACME(nil) }
func saveRenewal(_ context.Context, p *installPlan, _ string, _ int) error {
	if len(p.accountJSON) != 0 {
		return configureACME(nil)
	}
	return nil
}
