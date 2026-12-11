package recoveryexport

import (
	"archive/tar"
	"context"
	"errors"
	"time"

	"github.com/BlackVS/gonetik/internal/certcapture"
	"github.com/BlackVS/gonetik/internal/certcontainer"
)

// WriteCertificateArchive publishes version 2 with explicit certificate IDs.
// Ordinary streams are optional; WriteArchive remains the version-1 boundary.
func (r *Reader) WriteCertificateArchive(ctx context.Context, s CertificateSelection, maxBytes int64, o ArchiveOptions) (ArchiveResult, error) {
	return r.writeCertificateArchive(ctx, s, maxBytes, o, defaultArchiveOps())
}

func (r *Reader) writeCertificateArchive(ctx context.Context, s CertificateSelection, maxBytes int64, o ArchiveOptions, ops archiveOps) (ArchiveResult, error) {
	return r.archiveWriter().writeCertificateArchive(ctx, s, maxBytes, o, ops)
}

func (r *archiveWriter) writeCertificateArchive(ctx context.Context, s CertificateSelection, maxBytes int64, o ArchiveOptions, ops archiveOps) (ArchiveResult, error) {
	if o.IncludeSelection {
		return ArchiveResult{}, errors.New("public selection receipts require ordinary archive format 1")
	}
	if err := ctx.Err(); err != nil {
		return ArchiveResult{}, err
	}
	s, err := normalizeCertificateSelection(s)
	if err != nil {
		return ArchiveResult{}, err
	}
	if maxBytes <= 0 || maxBytes > certcontainer.MaxBytes {
		return ArchiveResult{}, errors.New("invalid certificate byte limit")
	}
	if o.Limits.IndexBytes <= 0 || int64(len(s.OperationIDs)) > o.Limits.IndexBytes/64 || (s.Ordinary != nil && int64(len(s.Ordinary.DeviceIDs)) > o.Limits.IndexBytes/64) {
		return ArchiveResult{}, errors.New("archive selection exceeds index budget")
	}
	return r.publishArchive(ctx, o, ops, func(ctx context.Context, tw *tar.Writer, created time.Time) (int, int, error) {
		return r.writeCertificateMembers(ctx, tw, created, s, maxBytes, o)
	})
}

func (r *archiveWriter) writeCertificateMembers(ctx context.Context, tw *tar.Writer, created time.Time, s CertificateSelection, maxBytes int64, o ArchiveOptions) (int, int, error) {
	var artifacts []manifestArtifact
	var certs []manifestCertificate
	var secrets []recoverySecret
	bindings := map[certcapture.Binding]bool{}
	var writeErr error
	devices, err := r.source.ReadCertificates(ctx, s, maxBytes, func(c Content) error {
		if int64(len(artifacts)) >= o.Limits.IndexBytes/64 {
			writeErr = errors.New("archive index budget exceeded")
			return writeErr
		}
		if e := writeTarMember(tw, c.Path, c.Data); e != nil {
			writeErr = errors.New("cannot write encrypted artifact")
			return writeErr
		}
		artifacts = append(artifacts, artifactForManifest(c.Artifact))
		if c.Kind == Binary {
			secrets = append(secrets, binaryRecoverySecret{Kind: binarySecretKind, DeviceID: c.DeviceID, BackupID: c.ID, Path: c.Path, Value: c.Password})
		}
		return nil
	}, func(c CertificateContent) error {
		a := c.Metadata()
		if e := writeTarMember(tw, a.Path, c.Data()); e != nil {
			writeErr = errors.New("cannot write encrypted certificate")
			return writeErr
		}
		certs = append(certs, certificateForManifest(a))
		bindings[a.Binding] = true
		if a.Selection.Mode == certcontainer.PrivateKeyRequired {
			secrets = append(secrets, certificateRecoverySecret{Kind: certificateSecretKind, DeviceID: a.Binding.DeviceID, DeviceInstanceID: a.Binding.InstanceID, OperationID: a.OperationID, Path: a.Path, Value: c.Password()})
		}
		return nil
	})
	if err != nil {
		if writeErr != nil {
			return 0, 0, writeErr
		}
		return 0, 0, err
	}
	for _, d := range devices {
		bindings[certcapture.Binding{DeviceID: d.ID, InstanceID: d.InstanceID}] = true
	}
	if !validSecretMappings(artifacts, certs, secrets) {
		return 0, 0, errors.New("invalid archive recovery-secret mapping")
	}
	manifest, err := encodeCertificateManifest(ctx, o.Limits.IndexBytes, created, o.ProducerVersion, s, devices, artifacts, certs)
	if err != nil {
		return 0, 0, err
	}
	if writeTarMember(tw, "manifest.json", manifest) != nil {
		return 0, 0, errors.New("cannot write encrypted manifest")
	}
	if len(secrets) > 0 {
		index, err := encodeRecoverySecrets(ctx, o.Limits.IndexBytes, secrets)
		if err != nil {
			return 0, 0, err
		}
		if writeTarMember(tw, "secrets.json", index) != nil {
			return 0, 0, errors.New("cannot write encrypted recovery-secret index")
		}
	}
	return len(bindings), len(artifacts) + len(certs), nil
}
