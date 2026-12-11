package recoveryexport

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/capturework"
	"github.com/BlackVS/gonetik/internal/certcontainer"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

// MetadataBytes reserves bounded encoded metadata, not Go heap usage. Ordinary
// rows reserve 8 KiB each; certificates reserve 3 MiB for their bounded JSON,
// attempt and scalar fields. Payload decoding has its own independent limits.
type captureLimits struct {
	Payload                                   Limits
	Workspace                                 capturework.Limits
	MetadataBytes, WALBytes, CertificateBytes int64
	ArtifactCount                             int
	PreparationTimeout                        time.Duration
	AssemblyTimeout                           time.Duration
}

type preparedArtifact struct {
	selectedArtifact
	sealed []byte
	token  string
}
type preparedCertificate struct {
	artifact CertificateArtifact
	sealed   []byte
	token    string
}

// preparedSource retains no database connection or artifact guard. The shared
// state owner remains alive in workspace until Close, preventing key rotation.
// Like Reader, use sequentially; Close must follow all reads.
type preparedSource struct {
	dir              string
	workspace        *capturework.Workspace
	reader           *Reader
	selection        CertificateSelection
	devices          []Device
	ordinary         []preparedArtifact
	certificates     []preparedCertificate
	certificateBytes int64
	assemblyTimeout  time.Duration
}

func (p *preparedSource) String() string { return "prepared archive source {private}" }

func normalizePrepared(s CertificateSelection, count int) (CertificateSelection, error) {
	if count <= 0 || len(s.OperationIDs) > count || (s.Ordinary != nil && (len(s.Ordinary.DeviceIDs) > count || len(s.Ordinary.Kinds) > 3)) {
		return CertificateSelection{}, errors.New("capture selection limit exceeded")
	}
	if len(s.OperationIDs) > 0 {
		return normalizeCertificateSelection(s)
	}
	if s.Ordinary == nil {
		return CertificateSelection{}, errors.New("capture selection required")
	}
	ids, kinds, err := normalize(*s.Ordinary)
	if err != nil {
		return CertificateSelection{}, err
	}
	return CertificateSelection{Ordinary: &Selection{DeviceIDs: ids, AllDevices: s.Ordinary.AllDevices, Kinds: kinds}}, nil
}

func prepareSource(ctx context.Context, dir string, selection CertificateSelection, limits captureLimits) (*preparedSource, error) {
	return prepareSourceAtSnapshot(ctx, dir, selection, limits, nil)
}

// Live reads must participate in WAL snapshots, independently of cold options.
func liveURI(path string) string {
	query := url.Values{
		"mode":    {"ro"},
		"_pragma": {"query_only(1)", "busy_timeout(250)"},
	}
	return sqliteURI(path, query.Encode())
}

// afterSnapshot is an internal test barrier, never a callback from an operator.
func prepareSourceAtSnapshot(ctx context.Context, dir string, selection CertificateSelection, limits captureLimits, afterSnapshot func(context.Context) error) (result *preparedSource, err error) {
	l := limits.Payload
	if l.TextBytes <= 0 || l.CompressedTextBytes <= 0 || l.BinaryBytes <= 0 || l.TotalBytes <= 0 || l.DecoderMemory == 0 || l.DecoderMemory >= 1<<63 || limits.MetadataBytes <= 0 || limits.WALBytes <= 0 || limits.PreparationTimeout <= 0 || limits.AssemblyTimeout <= 0 || limits.CertificateBytes <= 0 || limits.CertificateBytes > certcontainer.MaxBytes {
		return nil, errors.New("positive capture limits are required")
	}
	selection, err = normalizePrepared(selection, limits.ArtifactCount)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, limits.PreparationTimeout)
	defer cancel()
	dir, err = filepath.Abs(dir)
	if err != nil {
		return nil, errors.New("invalid capture directory")
	}
	w, err := capturework.Open(ctx, dir, limits.Workspace)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, w.Close())
			result = nil
		}
	}()
	for _, name := range []string{"master.key", "gonetik.db"} {
		if checkPath(filepath.Join(dir, name), false) != nil {
			return nil, errors.New("invalid capture source file")
		}
	}
	info, err := os.Stat(filepath.Join(dir, "master.key"))
	if err != nil || info.Size() != 32 {
		return nil, errors.New("invalid capture key")
	}
	key, err := os.ReadFile(filepath.Join(dir, "master.key"))
	defer clear(key)
	if err != nil || len(key) != 32 {
		return nil, errors.New("invalid capture key")
	}
	box, err := secret.New(key)
	if err != nil {
		return nil, errors.New("invalid capture key")
	}
	br, err := blob.OpenReadOnlyOwned(filepath.Join(dir, "blobs"), box, w.BlobWork)
	if err != nil {
		return nil, errors.New("cannot initialize capture decryption")
	}
	guard, err := w.Artifacts(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, guard.Close()) }()
	// Unlike OpenColdCopy, this private reader participates in WAL snapshots.
	db, err := sql.Open("sqlite", liveURI(filepath.Join(dir, "gonetik.db")))
	if err != nil {
		return nil, errors.New("cannot open capture database")
	}
	db.SetMaxOpenConns(1)
	defer func() { err = errors.Join(err, db.Close()) }()
	ctx, stop := watchCaptureWAL(ctx, filepath.Join(dir, "gonetik.db-wal"), limits.WALBytes)
	defer func() {
		stop()
		if cause := context.Cause(ctx); cause != nil {
			err = cause
		}
	}()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, errors.New("cannot start capture snapshot")
	}
	defer tx.Rollback()
	if err = sqlite.CheckRecoverySchema(ctx, tx); err != nil {
		return nil, err
	}
	if afterSnapshot != nil {
		if err = afterSnapshot(ctx); err != nil {
			return nil, err
		}
	}
	p := &preparedSource{dir: dir, workspace: w, reader: &Reader{box: box, blobs: br, limits: l}, selection: selection, certificateBytes: limits.CertificateBytes, assemblyTimeout: limits.AssemblyTimeout, devices: []Device{}}
	budget := limits.MetadataBytes
	charge := func(n int64) error {
		if n > budget {
			return errors.New("capture metadata budget exceeded")
		}
		budget -= n
		return nil
	}
	pins := map[string]string{}
	pin := func(id string) (string, error) {
		if token, ok := pins[id]; ok {
			return token, nil
		}
		token, e := w.Pin(ctx, id)
		if e == nil {
			pins[id] = token
		}
		return token, e
	}
	count := len(selection.OperationIDs)
	if selection.Ordinary != nil {
		s := selection.Ordinary
		n, e := checkCaptureDevices(ctx, tx, *s, limits.ArtifactCount)
		if e != nil {
			return nil, e
		}
		if n > (limits.ArtifactCount-count)/len(s.Kinds) {
			return nil, errors.New("capture artifact count exceeded")
		}
		if e = charge(int64(n) * 8192); e != nil {
			return nil, e
		}
		p.devices, err = selectDevices(ctx, tx, s.DeviceIDs, s.AllDevices)
		if err != nil {
			return nil, err
		}
		for _, d := range p.devices {
			for _, k := range s.Kinds {
				if err = charge(8192); err != nil {
					return nil, err
				}
				if err = checkCaptureArtifact(ctx, tx, d.ID, k); err != nil {
					return nil, err
				}
				a, e := p.reader.selectArtifact(ctx, tx, d.ID, k)
				if e != nil {
					return nil, e
				}
				item := preparedArtifact{selectedArtifact: a}
				if k == Binary {
					if tx.QueryRowContext(ctx, "SELECT password_sealed FROM binary_backups WHERE id=?", a.ID).Scan(&item.sealed) != nil {
						return nil, errors.New("cannot retain capture password")
					}
					item.token, e = pin(a.blobID)
				} else {
					var compressed []byte
					if tx.QueryRowContext(ctx, "SELECT raw_zstd FROM config_snapshots WHERE id=?", a.ID).Scan(&compressed) != nil {
						return nil, errors.New("cannot retain capture text")
					}
					item.token, e = w.WriteText(ctx, bytes.NewReader(compressed))
					clear(compressed)
				}
				if e != nil {
					return nil, e
				}
				p.ordinary = append(p.ordinary, item)
			}
		}
	}
	for i, id := range selection.OperationIDs {
		if err = charge(3 << 20); err != nil {
			return nil, err
		}
		a, e := selectCertificate(ctx, tx, id, limits.CertificateBytes)
		if e != nil {
			return nil, e
		}
		a.Path = fmt.Sprintf("certificates/%d.p12", i+1)
		item := preparedCertificate{artifact: a}
		if tx.QueryRowContext(ctx, "SELECT password_sealed FROM certificate_captures WHERE operation_id=?", id).Scan(&item.sealed) != nil {
			return nil, errCertificateRead
		}
		item.token, e = pin(id)
		if e != nil {
			return nil, e
		}
		p.certificates = append(p.certificates, item)
	}
	if err = checkCaptureWAL(filepath.Join(dir, "gonetik.db-wal"), limits.WALBytes); err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if tx.Commit() != nil {
		return nil, errors.New("cannot finish capture snapshot")
	}
	return p, nil
}

func (p *preparedSource) Close() error {
	if p.workspace == nil {
		return nil
	}
	err := p.workspace.Close()
	for i := range p.ordinary {
		clear(p.ordinary[i].sealed)
	}
	for i := range p.certificates {
		clear(p.certificates[i].sealed)
	}
	p.workspace = nil
	p.reader = nil
	p.ordinary = nil
	p.certificates = nil
	p.devices = nil
	return err
}

func (p *preparedSource) Read(ctx context.Context, s Selection, visit func(Content) error) ([]Device, error) {
	if len(p.selection.OperationIDs) != 0 {
		return nil, errors.New("capture selection changed")
	}
	return p.read(ctx, CertificateSelection{Ordinary: &s}, p.certificateBytes, visit, nil)
}
func (p *preparedSource) ReadCertificates(ctx context.Context, s CertificateSelection, maxBytes int64, ordinary func(Content) error, visit func(CertificateContent) error) ([]Device, error) {
	if len(s.OperationIDs) == 0 || visit == nil {
		return nil, errors.New("certificate visitor and selection required")
	}
	return p.read(ctx, s, maxBytes, ordinary, visit)
}
func (p *preparedSource) read(ctx context.Context, s CertificateSelection, maxBytes int64, ordinary func(Content) error, visit func(CertificateContent) error) (devices []Device, err error) {
	if p.workspace == nil {
		return nil, errors.New("capture source closed")
	}
	defer func() {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
	}()
	s, err = normalizePrepared(s, max(1, len(p.ordinary)+len(p.certificates)))
	if err != nil {
		return nil, err
	}
	if !sameCaptureSelection(s, p.selection) || maxBytes <= 0 || maxBytes > p.certificateBytes || (s.Ordinary != nil && ordinary == nil) {
		return nil, errors.New("capture selection, limit or visitor changed")
	}
	remaining := p.reader.limits.TotalBytes
	for _, item := range p.ordinary {
		var c Content
		if item.Kind == Binary {
			c, err = p.reader.decodeContent(ctx, item.selectedArtifact, remaining, item.sealed, nil, p.blobReader(ctx, item.token, 0))
		} else {
			err = p.workspace.ReadText(ctx, item.token, func(r io.Reader) error {
				var e error
				c, e = p.reader.decodeContent(ctx, item.selectedArtifact, remaining, nil, r, nil)
				if e == nil {
					_, e = io.Copy(io.Discard, r)
				} // Authenticate the complete spool.
				return e
			})
		}
		if err != nil {
			return nil, err
		}
		remaining -= int64(len(c.Data))
		if err = ordinary(c); err != nil {
			return nil, visitorError{err}
		}
	}
	for _, item := range p.certificates {
		if int64(item.artifact.Report.SizeBytes) > maxBytes {
			return nil, errCertificateRead
		}
		c, e := p.reader.decodeCertificate(ctx, item.artifact, remaining, item.sealed, p.blobReader(ctx, item.token, int64(item.artifact.Report.SizeBytes)+(64<<10)))
		if e != nil {
			return nil, e
		}
		remaining -= int64(len(c.Data()))
		if e = visit(c); e != nil {
			return nil, visitorError{e}
		}
	}
	return append([]Device{}, p.devices...), ctx.Err()
}

func sameCaptureSelection(a, b CertificateSelection) bool {
	if !slices.Equal(a.OperationIDs, b.OperationIDs) || (a.Ordinary == nil) != (b.Ordinary == nil) {
		return false
	}
	return a.Ordinary == nil || (a.Ordinary.AllDevices == b.Ordinary.AllDevices && slices.Equal(a.Ordinary.DeviceIDs, b.Ordinary.DeviceIDs) && slices.Equal(a.Ordinary.Kinds, b.Ordinary.Kinds))
}
func (p *preparedSource) blobReader(ctx context.Context, token string, maxCiphertext int64) func(io.Writer) error {
	return func(w io.Writer) error {
		path, err := p.workspace.PinPath(token)
		if err != nil {
			return err
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || (maxCiphertext > 0 && info.Size() > maxCiphertext) {
			return errors.New("invalid capture ciphertext size")
		}
		return p.reader.blobs.WithContext(ctx).Decrypt(f, w)
	}
}
