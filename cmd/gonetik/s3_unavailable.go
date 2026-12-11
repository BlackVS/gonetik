//go:build !gonetik_pro

package main

import (
	"context"
	"github.com/BlackVS/gonetik/internal/capability"
	"github.com/spf13/cobra"
)

func backupCopyCmd() *cobra.Command            { return unavailableCommand("copy-s3", capability.S3) }
func backupAbortS3Cmd() *cobra.Command         { return unavailableCommand("abort-s3", capability.S3) }
func backupInspectS3Cmd() *cobra.Command       { return unavailableCommand("inspect-s3", capability.S3) }
func backupExternalCmd(*string) *cobra.Command { return unavailableCommand("external", capability.S3) }
func instanceArchiveCopyCmd() *cobra.Command   { return unavailableCommand("copy-s3", capability.S3) }
func backupRecoveryS3Cmd(_ *string, download bool) *cobra.Command {
	name := "discover-s3"
	if download {
		name = "download-s3"
	}
	return unavailableCommand(name, capability.S3)
}
func prepareRecoverSource(context.Context, recoverPrompter, string, *recoverOptions) (recoverSource, error) {
	return nil, (capability.Set{}).Require(capability.S3)
}
