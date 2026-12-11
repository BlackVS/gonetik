package recoveryexport

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/BlackVS/gonetik/internal/capturework"
	"github.com/BlackVS/gonetik/internal/certcontainer"
)

// CaptureLimits bounds one live selection, staging and assembly. These logical
// byte budgets are not process memory limits or filesystem quotas.
type CaptureLimits = captureLimits

// DefaultCaptureLimits is a small-batch starting point. Larger selections must
// be explicitly budgeted and qualified in the operator's runtime environment.
func DefaultCaptureLimits() CaptureLimits {
	return CaptureLimits{
		Payload:       Limits{TextBytes: 1 << 20, CompressedTextBytes: 2 << 20, BinaryBytes: 16 << 20, TotalBytes: 64 << 20, DecoderMemory: 8 << 20},
		Workspace:     capturework.Limits{SourceBytes: 128 << 20, OutputBytes: 128 << 20, InstanceBytes: 256 << 20, Entries: 64},
		MetadataBytes: 16 << 20, WALBytes: 64 << 20, CertificateBytes: certcontainer.MaxBytes, ArtifactCount: 64,
		PreparationTimeout: 2 * time.Minute, AssemblyTimeout: 2 * time.Minute,
	}
}

// CaptureArchive freezes selected live artifacts and publishes an encrypted
// archive. Explicit certificate IDs select format 2; ordinary-only uses format
// 1. All cooperating writers must use the state/artifact/blob coordination
// protocol. The source is released before return, including on failure.
// A nonempty result.Path means publication committed, even if cleanup failed;
// callers must reconcile that file rather than retrying over it.
func CaptureArchive(ctx context.Context, dir string, selection CertificateSelection, limits CaptureLimits, options ArchiveOptions) (result ArchiveResult, err error) {
	if strings.TrimSpace(dir) == "" {
		return result, errors.New("live capture source is required")
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	p, err := prepareSource(ctx, dir, selection, limits)
	if err != nil {
		return result, err
	}
	defer func() {
		closeErr := p.Close()
		if closeErr != nil && result.Path != "" {
			err = errors.Join(err, errors.New("archive published, but capture cleanup failed; verify the output file before retrying"), closeErr)
		} else {
			err = errors.Join(err, closeErr)
		}
	}()
	if len(selection.OperationIDs) > 0 {
		return p.archiveWriter().writeCertificateArchive(ctx, selection, limits.CertificateBytes, options, defaultArchiveOps())
	}
	return p.archiveWriter().writeArchive(ctx, *selection.Ordinary, options, defaultArchiveOps())
}
