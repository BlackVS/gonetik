package main

import (
	"encoding/json"
	"errors"
	"os"
	"os/signal"

	"github.com/spf13/cobra"

	"github.com/BlackVS/gonetik/internal/certcontainer"
	"github.com/BlackVS/gonetik/internal/recoveryexport"
)

func backupExportCmd() *cobra.Command { return backupArchiveCmd(false) }

func backupCaptureCmd() *cobra.Command { return backupArchiveCmd(true) }

func backupArchiveCmd(live bool) *cobra.Command {
	var source, output, recipient string
	var ids []int64
	var all bool
	var selectionReceipt bool
	var destinationStaging bool
	var kinds []string
	var certificateIDs []string
	archiveVersion := 1
	certificateBytes := int64(certcontainer.MaxBytes)
	limits := recoveryexport.DefaultLimits()
	archiveLimits := recoveryexport.DefaultArchiveLimits()

	captureLimits := recoveryexport.DefaultCaptureLimits()
	operation := "export"
	if live {
		operation = "capture"
		limits = captureLimits.Payload
		archiveLimits.CiphertextBytes = captureLimits.Workspace.OutputBytes
		archiveLimits.IndexBytes = captureLimits.MetadataBytes
	}
	cmd := &cobra.Command{
		Use:   operation,
		Short: "Export selected recovery artifacts from an unchanged cold copy",
		Long:  "Export selected artifacts from a separate, unchanged cold copy. Version 1 selects the latest ordinary streams; version 2 requires exact published certificate operation IDs and optionally ordinary streams. Stop all writers while making that copy. Every selected device must have each requested kind. This command ignores application configuration, never collects fresh backups and never connects to routers.",
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) != 0 {
				return errors.New("backup " + operation + " takes flags only; see --help")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			if archiveVersion != 1 && archiveVersion != 2 {
				return errors.New("unsupported archive version")
			}
			if archiveVersion == 1 && cmd.Flags().Changed("certificate-id") {
				return errors.New("certificate selection requires archive version 2")
			}
			if archiveVersion == 2 && len(certificateIDs) == 0 {
				return errors.New("archive version 2 requires explicit certificate IDs")
			}
			hasOrdinary := archiveVersion == 1 || cmd.Flags().Changed("device-id") || cmd.Flags().Changed("all") || cmd.Flags().Changed("kind")
			if hasOrdinary && (len(kinds) == 0 || all == (len(ids) > 0)) {
				return errors.New("ordinary artifacts require kinds and either device IDs or all devices")
			}
			if output == "-" {
				return errors.New("backup " + operation + " requires an output file; stdout payloads are unsupported")
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
			defer stop()
			if err := ctx.Err(); err != nil {
				return err
			}
			selection := recoveryexport.Selection{DeviceIDs: ids, AllDevices: all}
			for _, kind := range kinds {
				selection.Kinds = append(selection.Kinds, recoveryexport.Kind(kind))
			}
			options := recoveryexport.ArchiveOptions{
				OutputPath: output, Recipient: recipient, ProducerVersion: version, Limits: archiveLimits,
				IncludeSelection:   selectionReceipt,
				DestinationStaging: destinationStaging,
			}
			certificates := recoveryexport.CertificateSelection{OperationIDs: certificateIDs}
			if hasOrdinary {
				certificates.Ordinary = &selection
			}
			var result recoveryexport.ArchiveResult
			var err error
			if live {
				captureLimits.Payload = limits
				captureLimits.CertificateBytes = certificateBytes
				result, err = recoveryexport.CaptureArchive(ctx, source, certificates, captureLimits, options)
			} else {
				reader, openErr := recoveryexport.OpenColdCopy(source, limits)
				if openErr != nil {
					return openErr
				}
				defer reader.Close()
				if archiveVersion == 1 {
					result, err = reader.WriteArchive(ctx, selection, options)
				} else {
					result, err = reader.WriteCertificateArchive(ctx, certificates, certificateBytes, options)
				}
			}
			if err != nil && result.Path == "" {
				return err
			}
			summary := struct {
				Output          string                           `json:"output"`
				Devices         int                              `json:"devices"`
				Artifacts       int                              `json:"artifacts"`
				CiphertextBytes int64                            `json:"ciphertext_bytes"`
				SHA256          string                           `json:"sha256"`
				Selection       []recoveryexport.ArtifactReceipt `json:"selection,omitempty"`
				CleanupRequired bool                             `json:"cleanup_required,omitempty"`
			}{result.Path, result.DeviceCount, result.ArtifactCount, result.CiphertextBytes, result.SHA256, result.Selection, err != nil}
			if err := json.NewEncoder(cmd.OutOrStdout()).Encode(summary); err != nil {
				return errors.New("archive published, but completion summary could not be written; verify the output file before retrying")
			}
			return err
		},
	}
	// Flag parsers can echo invalid values, including an accidentally supplied
	// private identity. Report flag names in help rather than echoing inputs.
	cmd.SetFlagErrorFunc(func(_ *cobra.Command, _ error) error {
		return errors.New("invalid backup " + operation + " flags; see --help")
	})
	f := cmd.Flags()
	f.BoolVar(&selectionReceipt, "selection-receipt", false, "include public artifact IDs and timestamps (ordinary format, at most 64 artifacts)")
	f.StringVar(&source, "source", "", "existing unchanged cold-copy directory; application config is ignored")
	f.IntVar(&archiveVersion, "archive-version", 1, "archive format: 1 for ordinary artifacts, 2 for explicit certificates with optional ordinary artifacts")
	f.StringSliceVar(&certificateIDs, "certificate-id", nil, "published certificate operation IDs for version 2 (repeat or comma-separate)")
	f.Int64SliceVar(&ids, "device-id", nil, "inventory IDs to include (repeat or comma-separate); choose this or --all")
	f.BoolVar(&all, "all", false, "explicitly select every device in the cold copy")
	f.StringSliceVar(&kinds, "kind", nil, "artifact kinds: plain,sensitive,binary (repeat or comma-separate)")
	f.StringVar(&recipient, "recipient", "", "independent age X25519 public recipient (age1...); never a private identity")
	f.StringVar(&output, "output", "", "new encrypted archive file outside the source; parent must exist")
	f.Int64Var(&limits.TextBytes, "max-text-bytes", limits.TextBytes, "maximum decoded bytes per text artifact")
	f.Int64Var(&limits.CompressedTextBytes, "max-compressed-text-bytes", limits.CompressedTextBytes, "maximum compressed bytes per text artifact")
	f.Uint64Var(&limits.DecoderMemory, "max-decoder-memory-bytes", limits.DecoderMemory, "maximum text decoder window bytes")
	f.Int64Var(&limits.BinaryBytes, "max-binary-bytes", limits.BinaryBytes, "maximum bytes per binary artifact")
	f.Int64Var(&certificateBytes, "max-certificate-bytes", certificateBytes, "maximum bytes per certificate container; cannot exceed 4 MiB")
	f.Int64Var(&limits.TotalBytes, "max-total-bytes", limits.TotalBytes, "maximum total raw artifact bytes")
	f.Int64Var(&archiveLimits.CiphertextBytes, "max-ciphertext-bytes", archiveLimits.CiphertextBytes, "maximum encrypted output bytes including metadata and padding")
	f.Int64Var(&archiveLimits.IndexBytes, "max-index-bytes", archiveLimits.IndexBytes, "maximum encoded bytes per JSON index")
	if live {
		f.BoolVar(&destinationStaging, "destination-staging", false, "stage ciphertext beside output; caller must reconcile output.partial after process death")
		_ = f.MarkHidden("destination-staging")
		cmd.Short = "Create an encrypted archive of selected live stored artifacts"
		cmd.Long = "Capture selected stored artifacts while cooperating writers remain active. This reads a consistent selection, then releases its database snapshot before encrypted assembly. It ignores application configuration, never collects fresh backups and never contacts routers or storage services. Use the same current Gonetik version for all processes. See docs/live-archive-capture.md for resource qualification and filesystem requirements."
		f.Lookup("source").Usage = "existing live data directory; application config is ignored"
		f.Lookup("all").Usage = "explicitly select every device, subject to capture budgets"
		f.Int64Var(&captureLimits.Workspace.SourceBytes, "max-source-bytes", captureLimits.Workspace.SourceBytes, "maximum retained ciphertext pins and encrypted text spools")
		f.Int64Var(&captureLimits.Workspace.OutputBytes, "max-staged-output-bytes", captureLimits.Workspace.OutputBytes, "reserved ciphertext output bytes; also bounds actual output")
		f.Int64Var(&captureLimits.Workspace.InstanceBytes, "max-workspace-bytes", captureLimits.Workspace.InstanceBytes, "logical workspace budget; must cover source plus output reservation")
		f.IntVar(&captureLimits.Workspace.Entries, "max-source-entries", captureLimits.Workspace.Entries, "maximum source spool and pin entries")
		f.IntVar(&captureLimits.ArtifactCount, "max-artifacts", captureLimits.ArtifactCount, "maximum selected artifacts and inventory rows")
		f.Int64Var(&captureLimits.MetadataBytes, "max-metadata-bytes", captureLimits.MetadataBytes, "maximum reserved selection metadata bytes")
		f.Int64Var(&captureLimits.WALBytes, "max-wal-bytes", captureLimits.WALBytes, "abort threshold for sampled WAL size during preparation")
		f.DurationVar(&captureLimits.PreparationTimeout, "preparation-timeout", captureLimits.PreparationTimeout, "preparation deadline including admission and cleanup")
		f.DurationVar(&captureLimits.AssemblyTimeout, "assembly-timeout", captureLimits.AssemblyTimeout, "separate archive assembly deadline")
	}
	for _, name := range []string{"source", "recipient", "output"} {
		_ = cmd.MarkFlagRequired(name)
	}
	cmd.MarkFlagsMutuallyExclusive("device-id", "all")
	return cmd
}
