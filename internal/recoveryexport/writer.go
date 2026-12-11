package recoveryexport

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/age"

	"github.com/BlackVS/gonetik/internal/fsperm"
)

type ArchiveLimits struct{ CiphertextBytes, IndexBytes int64 }

func DefaultArchiveLimits() ArchiveLimits {
	return ArchiveLimits{CiphertextBytes: 9 << 30, IndexBytes: 16 << 20}
}

type ArchiveOptions struct {
	OutputPath, Recipient, ProducerVersion string
	Limits                                 ArchiveLimits
	// IncludeSelection requests a bounded public receipt for ordinary artifacts.
	IncludeSelection bool
	// DestinationStaging is for a durable caller that owns OutputPath + ".partial"
	// and reconciles it after process death. Live capture still reserves and
	// enforces its output budget, but publication stays on the destination mount.
	DestinationStaging bool
}

// ArchiveResult contains no artifact bodies, inventory names or passwords.
type ArchiveResult struct {
	Path, SHA256               string
	DeviceCount, ArtifactCount int
	CiphertextBytes            int64
	Selection                  []ArtifactReceipt
}

// ArtifactReceipt identifies the frozen selection without names or secrets.
type ArtifactReceipt struct {
	DeviceID   int64      `json:"device_id"`
	ArtifactID int64      `json:"artifact_id"`
	Kind       Kind       `json:"kind"`
	TakenAt    time.Time  `json:"taken_at"`
	CheckedAt  *time.Time `json:"checked_at,omitempty"`
}

type archiveFile interface {
	io.Writer
	Sync() error
	Close() error
}
type archiveOps struct {
	create   func(string) (archiveFile, error)
	link     func(string, string) error
	restrict func(string) error
}

func defaultArchiveOps() archiveOps {
	return archiveOps{
		create: func(path string) (archiveFile, error) {
			return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		},
		link: os.Link, restrict: fsperm.RestrictToOwner,
	}
}

// WriteArchive publishes a complete recipient-encrypted tar without replacing
// any destination. The output parent must be operator-controlled and support
// hard links. Cancellation observed before publication aborts; publication is
// the commit point and is not undone by a later cancellation. No CLI is started.
func (r *Reader) WriteArchive(ctx context.Context, selection Selection, options ArchiveOptions) (ArchiveResult, error) {
	return r.writeArchive(ctx, selection, options, defaultArchiveOps())
}

func (r *Reader) writeArchive(ctx context.Context, s Selection, o ArchiveOptions, ops archiveOps) (ArchiveResult, error) {
	return r.archiveWriter().writeArchive(ctx, s, o, ops)
}

func (r *archiveWriter) writeArchive(ctx context.Context, s Selection, o ArchiveOptions, ops archiveOps) (ArchiveResult, error) {
	if err := ctx.Err(); err != nil {
		return ArchiveResult{}, err
	}
	ids, kinds, err := normalize(s)
	if err != nil {
		return ArchiveResult{}, err
	}
	if o.Limits.IndexBytes <= 0 || int64(len(ids)) > o.Limits.IndexBytes/64 {
		return ArchiveResult{}, errors.New("archive selection exceeds index budget")
	}
	s = Selection{DeviceIDs: ids, AllDevices: s.AllDevices, Kinds: kinds}
	var selected []ArtifactReceipt
	result, err := r.publishArchive(ctx, o, ops, func(ctx context.Context, tw *tar.Writer, created time.Time) (int, int, error) {
		return r.writeV1Members(ctx, tw, created, s, o, &selected)
	})
	if result.Path != "" {
		result.Selection = selected
	}
	return result, err
}

func (r *archiveWriter) writeV1Members(ctx context.Context, tw *tar.Writer, created time.Time, s Selection, o ArchiveOptions, selected *[]ArtifactReceipt) (int, int, error) {
	var artifacts []manifestArtifact
	var passwords []archivePassword
	var writeErr error
	devices, err := r.source.Read(ctx, s, func(c Content) error {
		if o.IncludeSelection {
			if len(*selected) >= 64 {
				return errors.New("public selection receipt exceeds 64 artifacts")
			}
			*selected = append(*selected, ArtifactReceipt{DeviceID: c.DeviceID, ArtifactID: c.ID, Kind: c.Kind, TakenAt: c.TakenAt, CheckedAt: c.CheckedAt})
		}
		if int64(len(artifacts)) >= o.Limits.IndexBytes/64 {
			writeErr = stage(c.Artifact, "archive index budget exceeded")
			return writeErr
		}
		if err := writeTarMember(tw, c.Path, c.Data); err != nil {
			writeErr = stage(c.Artifact, "cannot write encrypted artifact")
			return writeErr
		}
		artifacts = append(artifacts, artifactForManifest(c.Artifact))
		if c.Kind == Binary {
			passwords = append(passwords, archivePassword{DeviceID: c.DeviceID, BackupID: c.ID, Path: c.Path, Password: c.Password})
		}
		return nil
	})
	if err != nil {
		if ctx.Err() != nil {
			return 0, 0, ctx.Err()
		}
		if writeErr != nil {
			return 0, 0, writeErr
		}
		return 0, 0, err
	}
	manifest, err := encodeManifest(ctx, o.Limits.IndexBytes, created, o.ProducerVersion, s, devices, artifacts)
	if err != nil {
		return 0, 0, err
	}
	if err := writeTarMember(tw, "manifest.json", manifest); err != nil {
		return 0, 0, errors.New("cannot write encrypted manifest")
	}
	if len(passwords) > 0 {
		index, err := encodePasswords(ctx, o.Limits.IndexBytes, passwords)
		if err != nil {
			return 0, 0, err
		}
		if err := writeTarMember(tw, "passwords.json", index); err != nil {
			return 0, 0, errors.New("cannot write encrypted password index")
		}
	}
	return len(devices), len(artifacts), nil
}

// Archive formats share this encrypted, no-overwrite publication boundary.
func (r *archiveWriter) publishArchive(ctx context.Context, o ArchiveOptions, ops archiveOps, body func(context.Context, *tar.Writer, time.Time) (int, int, error)) (result ArchiveResult, err error) {
	if r.assemblyTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, r.assemblyTimeout)
		defer cancel()
	}
	defer func() {
		if result.Path == "" && ctx.Err() != nil {
			err = ctx.Err()
		}
	}()
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if o.Limits.CiphertextBytes <= 0 || o.Limits.IndexBytes <= 0 {
		return result, errors.New("positive archive byte limits are required")
	}
	if strings.TrimSpace(o.ProducerVersion) == "" || checkIndexStrings(o.Limits.IndexBytes, o.ProducerVersion) != nil {
		return result, errors.New("invalid archive producer version")
	}
	rcpt, err := age.ParseX25519Recipient(o.Recipient)
	if err != nil {
		return result, errors.New("an X25519 public archive recipient is required")
	}
	dest, err := r.archiveDestination(o.OutputPath)
	if err != nil {
		return result, err
	}
	var work, temp string
	if r.stageOutput != nil {
		var ceiling int64
		temp, ceiling, err = r.stageOutput(ctx)
		if err != nil {
			return result, err
		}
		if ceiling <= 0 {
			return result, errors.New("invalid capture output reservation")
		}
		o.Limits.CiphertextBytes = min(o.Limits.CiphertextBytes, ceiling)
		if o.DestinationStaging {
			temp = dest + ".partial"
		}
	} else {
		work, err = os.MkdirTemp(filepath.Dir(dest), ".gonetik-export-")
		if err != nil {
			return result, errors.New("cannot create encrypted archive workspace")
		}
		temp = filepath.Join(work, "payload.age")
	}
	created := false
	defer func() {
		if created {
			if removeErr := os.Remove(temp); removeErr != nil && !os.IsNotExist(removeErr) && o.DestinationStaging {
				err = errors.Join(err, errors.New("destination ciphertext cleanup requires reconciliation"))
			}
		}
		if work != "" {
			_ = os.Remove(work)
		}
	}()
	if err := ops.restrict(filepath.Dir(temp)); err != nil {
		return result, errors.New("cannot restrict encrypted archive workspace")
	}
	f, err := ops.create(temp)
	if err != nil {
		return result, errors.New("cannot create encrypted archive file")
	}
	created = true
	defer f.Close()
	cipher := &archiveSink{writer: f, ctx: ctx, limit: o.Limits.CiphertextBytes, digest: sha256.New()}
	enc, err := age.Encrypt(cipher, rcpt)
	if err != nil {
		return result, errors.New("cannot initialize archive encryption")
	}
	tw := tar.NewWriter(enc)
	deviceCount, artifactCount, err := body(ctx, tw, time.Now().UTC())
	if err != nil {
		if ctx.Err() != nil {
			return result, ctx.Err()
		}
		return result, err
	}
	if err := tw.Close(); err != nil {
		return result, errors.New("cannot finish archive tar stream")
	}
	if err := enc.Close(); err != nil {
		return result, errors.New("cannot finish archive encryption")
	}
	if err := f.Sync(); err != nil {
		return result, errors.New("cannot sync encrypted archive")
	}
	if err := f.Close(); err != nil {
		return result, errors.New("cannot close encrypted archive")
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	// Link is the atomic no-replacement commit. Never fall back to Rename:
	// its overwrite behavior differs across supported platforms.
	if err := ops.link(temp, dest); err != nil {
		return result, errors.New("cannot publish archive without overwrite; hard links are required")
	}
	return ArchiveResult{Path: dest, SHA256: hex.EncodeToString(cipher.digest.Sum(nil)), DeviceCount: deviceCount, ArtifactCount: artifactCount, CiphertextBytes: cipher.written}, nil
}

func (r *archiveWriter) archiveDestination(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", errors.New("archive output path is required")
	}
	dest, err := filepath.Abs(path)
	if err != nil {
		return "", errors.New("invalid archive output path")
	}
	if len(r.sourceDirs) == 0 {
		return "", errors.New("archive source directories are required")
	}
	for _, dir := range r.sourceDirs {
		if !filepath.IsAbs(dir) {
			return "", errors.New("archive source directory must be absolute")
		}
		rel, err := filepath.Rel(dir, dest)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return "", errors.New("archive output must be outside the source directories")
		}
	}
	if checkPath(filepath.Dir(dest), true) != nil {
		return "", errors.New("archive output parent must be an existing unlinked directory")
	}
	if _, err := os.Lstat(dest); !os.IsNotExist(err) {
		return "", errors.New("archive destination already exists or is unreadable")
	}
	return dest, nil
}

func writeTarMember(tw *tar.Writer, name string, data []byte) error {
	if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0600, Size: int64(len(data)), ModTime: time.Unix(0, 0).UTC(), Format: tar.FormatUSTAR}); err != nil {
		return err
	}
	_, err := tw.Write(data)
	return err
}

type archiveSink struct {
	writer         io.Writer
	ctx            context.Context
	digest         hash.Hash
	limit, written int64
}

func (w *archiveSink) Write(p []byte) (int, error) {
	if err := w.ctx.Err(); err != nil {
		return 0, err
	}
	if int64(len(p)) > w.limit-w.written {
		return 0, errors.New("archive ciphertext byte limit exceeded")
	}
	n, err := w.writer.Write(p)
	_, _ = w.digest.Write(p[:n])
	w.written += int64(n)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	return n, err
}
