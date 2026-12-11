package main

import (
	"errors"
	"os"
	"os/signal"

	"github.com/BlackVS/gonetik/internal/recoveryexport"
	"github.com/spf13/cobra"
)

func recoveryExportCmd(cfgPath *string) *cobra.Command {
	var artifact, output string
	cmd := &cobra.Command{Use: "export OPERATION", Short: "Publish a private plaintext tar containing one verified artifact, metadata and its password", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
		defer stop()
		if artifact == "" || output == "" || output == "-" {
			return errors.New("supply --artifact and a new --output file")
		}
		st, _, storage, err := openRecovery(ctx, *cfgPath, false)
		if err != nil {
			return err
		}
		defer st.Close()
		if err = recoveryexport.ExportArtifact(ctx, st, storage, args[0], artifact, output); err != nil {
			return err
		}
		return recoveryJSON(cmd, struct{ OperationID, ArtifactID, Output string }{args[0], artifact, output})
	}}
	cmd.Flags().StringVar(&artifact, "artifact", "", "exact artifact ID from committed status")
	cmd.Flags().StringVar(&output, "output", "", "new private plaintext tar path; existing files are refused")
	return cmd
}
