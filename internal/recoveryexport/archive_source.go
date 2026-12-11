package recoveryexport

import (
	"context"
	"errors"
	"time"
)

// archiveSource is private: implementations must validate the complete explicit
// selection and every payload, checksum and password before emitting content.
// Visitors borrow one bounded payload at a time. Any error invalidates the whole
// archive, even after earlier visits. The source owns its lifetime; the encoder
// neither opens a database nor acquires or releases source coordination.
// A prepared source freezes a normalized selection and rejects semantic changes;
// reordering the same explicit IDs or kinds does not change the selection.
type archiveSource interface {
	Read(context.Context, Selection, func(Content) error) ([]Device, error)
	ReadCertificates(context.Context, CertificateSelection, int64, func(Content) error, func(CertificateContent) error) ([]Device, error)
}

// sourceDirs exclude every original source and staging root from publication.
// Callers retain the source until assembly returns, including on cancellation.
type archiveWriter struct {
	source          archiveSource
	sourceDirs      []string
	stageOutput     func(context.Context) (string, int64, error)
	assemblyTimeout time.Duration
}

func (r *Reader) archiveWriter() *archiveWriter {
	return &archiveWriter{source: r, sourceDirs: []string{r.dir}}
}

func (p *preparedSource) archiveWriter() *archiveWriter {
	return &archiveWriter{source: p, sourceDirs: []string{p.dir}, stageOutput: p.reserveOutput, assemblyTimeout: p.assemblyTimeout}
}

func (p *preparedSource) reserveOutput(ctx context.Context) (string, int64, error) {
	if p.workspace == nil {
		return "", 0, errors.New("capture source closed")
	}
	return p.workspace.ReserveOutput(ctx)
}
