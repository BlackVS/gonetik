// Package recoveryexport exports selected stored artifacts from a cold copy or
// a coordinated live capture. It never initializes the application or starts
// network work.
package recoveryexport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

type Kind string

const (
	Plain     Kind = "plain"
	Sensitive Kind = "sensitive"
	Binary    Kind = "binary"
)

type Selection struct {
	DeviceIDs  []int64
	AllDevices bool
	Kinds      []Kind
}

// Limits are byte budgets, not claims about fleet sizes. Zero is invalid;
// callers opt into the defaults explicitly. Only one payload is held at a time.
type Limits struct {
	TextBytes, CompressedTextBytes, BinaryBytes, TotalBytes int64
	DecoderMemory                                           uint64
}

func DefaultLimits() Limits {
	return Limits{TextBytes: 32 << 20, CompressedTextBytes: 64 << 20, BinaryBytes: 256 << 20, TotalBytes: 8 << 30, DecoderMemory: 64 << 20}
}

type Device struct {
	ID                                          int64
	InstanceID, Name, Address, Board, OSVersion string
}

type Artifact struct {
	DeviceID, ID                         int64
	Kind                                 Kind
	Path, OSVersion, SHA256, CanonSHA256 string
	TakenAt                              time.Time
	CheckedAt                            *time.Time
	SizeBytes                            int64
}

// Content contains secrets. Data is the raw text or RouterOS-encrypted binary;
// Password is the binary's RouterOS password. Neither belongs in logs or JSON.
type Content struct {
	Artifact
	Data     []byte `json:"-"`
	Password string `json:"-"`
}

func (c Content) String() string {
	return fmt.Sprintf("Content{DeviceID:%d ID:%d Kind:%s Data:<redacted> Password:<redacted>}", c.DeviceID, c.ID, c.Kind)
}

type Reader struct {
	db     *sql.DB
	dir    string
	box    *secret.Box
	blobs  *blob.Reader
	limits Limits
}

// OpenColdCopy requires an existing private database/key/blob set. The caller
// must keep every writer stopped for this copy's lifetime. Sidecar absence is
// checked, but is not proof of that precondition. No files or ACLs are changed.
func OpenColdCopy(dir string, limits Limits) (*Reader, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("cold-copy source is required")
	}
	if limits.TextBytes <= 0 || limits.CompressedTextBytes <= 0 || limits.BinaryBytes <= 0 || limits.TotalBytes <= 0 || limits.DecoderMemory == 0 || limits.DecoderMemory >= 1<<63 {
		return nil, errors.New("positive recovery byte limits are required")
	}
	abs, err := filepath.Abs(dir)
	if err != nil || checkPath(abs, true) != nil {
		return nil, errors.New("invalid cold-copy directory")
	}
	for _, name := range []string{"gonetik.db", "master.key"} {
		if checkPath(filepath.Join(abs, name), false) != nil {
			return nil, fmt.Errorf("invalid cold-copy %s file", name)
		}
	}
	if checkPath(filepath.Join(abs, "blobs"), true) != nil {
		return nil, errors.New("invalid cold-copy blob directory")
	}
	if err := checkSidecars(abs); err != nil {
		return nil, err
	}
	info, err := os.Stat(filepath.Join(abs, "master.key"))
	if err != nil || info.Size() != 32 {
		return nil, errors.New("invalid cold-copy master key")
	}
	key, err := os.ReadFile(filepath.Join(abs, "master.key"))
	if err != nil || len(key) != 32 {
		return nil, errors.New("invalid cold-copy master key")
	}
	box, err := secret.New(key)
	if err != nil {
		return nil, errors.New("invalid cold-copy master key")
	}
	br, err := blob.OpenReadOnly(filepath.Join(abs, "blobs"), box)
	if err != nil {
		return nil, errors.New("cannot initialize read-only blob decryption")
	}
	db, err := sql.Open("sqlite", coldURI(filepath.Join(abs, "gonetik.db")))
	if err != nil {
		return nil, errors.New("cannot open cold-copy database")
	}
	db.SetMaxOpenConns(1)
	r := &Reader{db: db, dir: abs, box: box, blobs: br, limits: limits}
	return r, nil
}

func (r *Reader) Close() error { return r.db.Close() }

func coldURI(path string) string {
	return sqliteURI(path, "mode=ro&immutable=1")
}

func sqliteURI(path, query string) string {
	p := filepath.ToSlash(path)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	u := url.URL{Scheme: "file", Path: p, RawQuery: query}
	return u.String()
}

func checkSidecars(dir string) error {
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		_, err := os.Lstat(filepath.Join(dir, "gonetik.db"+suffix))
		if !os.IsNotExist(err) {
			return errors.New("cold-copy database sidecar present or unreadable")
		}
	}
	return nil
}

// Check ancestors too: a regular leaf below a link is still outside the
// promised unchanged tree. The trusted operator must prevent concurrent swaps.
func checkPath(path string, dir bool) error {
	for first := true; ; first = false {
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return errors.New("linked source path")
		}
		if (first && !dir && !info.Mode().IsRegular()) || ((!first || dir) && !info.IsDir()) {
			return errors.New("unexpected source file type")
		}
		parent := filepath.Dir(path)
		if parent == path {
			return nil
		}
		path = parent
	}
}

// Read resolves all requested streams before visiting payloads. A later corrupt
// payload or callback failure can follow successful visits: discard the entire
// output on ANY error. The callback may retain data, but that escapes the
// reader's one-payload memory bound. Read and Close must not run concurrently.
func (r *Reader) Read(ctx context.Context, selection Selection, visit func(Content) error) ([]Device, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ids, kinds, err := normalize(selection)
	if err != nil {
		return nil, err
	}
	if visit == nil {
		return nil, errors.New("artifact visitor is required")
	}
	if err := checkSidecars(r.dir); err != nil {
		return nil, err
	}
	tx, err := r.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, errors.New("cannot read cold-copy database")
	}
	defer tx.Rollback()
	if err := sqlite.CheckRecoverySchema(ctx, tx); err != nil {
		return nil, err
	}
	devices, err := selectDevices(ctx, tx, ids, selection.AllDevices)
	if err != nil {
		return nil, err
	}
	var selected []selectedArtifact
	for _, d := range devices {
		for _, kind := range kinds {
			a, err := r.selectArtifact(ctx, tx, d.ID, kind)
			if err != nil {
				return nil, err
			}
			selected = append(selected, a)
		}
	}
	remaining := r.limits.TotalBytes
	for _, a := range selected {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		content, err := r.readContent(ctx, tx, a, remaining)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, err
		}
		remaining -= int64(len(content.Data))
		if err := visit(content); err != nil {
			return nil, visitorError{err}
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, errors.New("cannot finish cold-copy read")
	}
	return devices, nil
}

type visitorError struct{ cause error }

func (e visitorError) Error() string { return "artifact visitor failed" }
func (e visitorError) Unwrap() error { return e.cause }

func normalize(s Selection) ([]int64, []Kind, error) {
	if s.AllDevices == (len(s.DeviceIDs) > 0) {
		return nil, nil, errors.New("choose device IDs or all devices")
	}
	ids := slices.Clone(s.DeviceIDs)
	slices.Sort(ids)
	for i, id := range ids {
		if id <= 0 || (i > 0 && id == ids[i-1]) {
			return nil, nil, errors.New("invalid or duplicate device ID")
		}
	}
	kinds := slices.Clone(s.Kinds)
	slices.Sort(kinds)
	if len(kinds) == 0 {
		return nil, nil, errors.New("artifact kinds are required")
	}
	for i, k := range kinds {
		if (k != Plain && k != Sensitive && k != Binary) || (i > 0 && k == kinds[i-1]) {
			return nil, nil, errors.New("invalid or duplicate artifact kind")
		}
	}
	return ids, kinds, nil
}

func selectDevices(ctx context.Context, tx *sql.Tx, ids []int64, all bool) ([]Device, error) {
	query := "SELECT id, instance_id, name, address, board, os_version FROM devices"
	var args []any
	if !all {
		query += " WHERE id IN (" + strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",") + ")"
		for _, id := range ids {
			args = append(args, id)
		}
	}
	rows, err := tx.QueryContext(ctx, query+" ORDER BY id", args...)
	if err != nil {
		return nil, errors.New("cannot read recovery inventory")
	}
	defer rows.Close()
	var devices []Device
	for rows.Next() {
		var d Device
		if err := rows.Scan(&d.ID, &d.InstanceID, &d.Name, &d.Address, &d.Board, &d.OSVersion); err != nil || d.ID <= 0 || d.InstanceID == "" || d.Name == "" || d.Address == "" {
			return nil, errors.New("invalid recovery inventory")
		}
		devices = append(devices, d)
	}
	if rows.Err() != nil {
		return nil, errors.New("cannot read recovery inventory")
	}
	if len(devices) == 0 || (!all && len(devices) != len(ids)) {
		return nil, errors.New("requested recovery device missing")
	}
	return devices, nil
}

type selectedArtifact struct {
	Artifact
	blobID, passwordRef string
	compressedSize      int64
}

func stage(a Artifact, message string) error {
	return fmt.Errorf("device %d %s artifact %d: %s", a.DeviceID, a.Kind, a.ID, message)
}

func (r *Reader) selectArtifact(ctx context.Context, tx *sql.Tx, deviceID int64, kind Kind) (selectedArtifact, error) {
	return r.selectArtifactID(ctx, tx, deviceID, kind, 0)
}

// id zero keeps the export selection of the latest artifact; history checks
// supply a positive ID and must never silently fall back to a newer version.
func (r *Reader) selectArtifactID(ctx context.Context, tx *sql.Tx, deviceID int64, kind Kind, id int64) (selectedArtifact, error) {
	a := selectedArtifact{Artifact: Artifact{DeviceID: deviceID, Kind: kind}}
	filter := ""
	args := []any{deviceID}
	if kind != Binary {
		args = append(args, kind == Sensitive)
	}
	if id != 0 {
		filter = " AND id=?"
		args = append(args, id)
	}
	var taken, checked string
	var err error
	if kind == Binary {
		var sealedSize int64
		err = tx.QueryRowContext(ctx, `SELECT id,taken_at,os_version,blob_id,sha256,size_bytes,backup_password_ref,COALESCE(length(password_sealed),0)
		FROM binary_backups WHERE device_id=?`+filter+` ORDER BY taken_at DESC,id DESC LIMIT 1`, args...).Scan(&a.ID, &taken, &a.OSVersion, &a.blobID, &a.SHA256, &a.SizeBytes, &a.passwordRef, &sealedSize)
		if err == nil && (!hexSize(a.blobID, 16) || !hexSize(a.SHA256, 32) || a.SizeBytes <= 0 || a.SizeBytes > r.limits.BinaryBytes || sealedSize > 4096) {
			return a, stage(a.Artifact, "invalid binary metadata or byte limit")
		}
	} else {
		err = tx.QueryRowContext(ctx, `SELECT id,taken_at,checked_at,os_version,canon_sha256,length(raw_zstd)
		FROM config_snapshots WHERE device_id=? AND sensitive=?`+filter+` ORDER BY taken_at DESC,id DESC LIMIT 1`, args...).Scan(&a.ID, &taken, &checked, &a.OSVersion, &a.CanonSHA256, &a.compressedSize)
		if err == nil && (!hexSize(a.CanonSHA256, 32) || a.compressedSize <= 0 || a.compressedSize > r.limits.CompressedTextBytes) {
			return a, stage(a.Artifact, "invalid text metadata or byte limit")
		}
	}
	if err != nil {
		return a, stage(a.Artifact, "requested artifact missing or unreadable")
	}
	if a.ID <= 0 {
		return a, stage(a.Artifact, "invalid artifact ID")
	}
	a.TakenAt, err = time.Parse(time.RFC3339Nano, taken)
	if err != nil {
		return a, stage(a.Artifact, "invalid capture time")
	}
	a.TakenAt = a.TakenAt.UTC()
	if checked != "" {
		t, err := time.Parse(time.RFC3339Nano, checked)
		if err != nil {
			return a, stage(a.Artifact, "invalid check time")
		}
		t = t.UTC()
		a.CheckedAt = &t
	}
	ext := "rsc"
	if kind == Binary {
		ext = "backup"
	}
	a.Path = fmt.Sprintf("devices/%d/%s-%d.%s", deviceID, kind, a.ID, ext)
	return a, nil
}

func hexSize(s string, n int) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == n && s == strings.ToLower(s)
}

func (r *Reader) readContent(ctx context.Context, tx *sql.Tx, a selectedArtifact, remaining int64) (Content, error) {
	var sealed, compressed []byte
	if a.Kind == Binary {
		if tx.QueryRowContext(ctx, "SELECT password_sealed FROM binary_backups WHERE id=? AND device_id=?", a.ID, a.DeviceID).Scan(&sealed) != nil {
			return Content{}, stage(a.Artifact, "cannot read recovery password")
		}
	} else {
		if tx.QueryRowContext(ctx, "SELECT raw_zstd FROM config_snapshots WHERE id=? AND device_id=? AND sensitive=?", a.ID, a.DeviceID, a.Kind == Sensitive).Scan(&compressed) != nil {
			return Content{}, stage(a.Artifact, "cannot read text body")
		}
	}
	return r.decodeContent(ctx, a, remaining, sealed, bytes.NewReader(compressed), func(w io.Writer) error {
		path := filepath.Join(r.dir, "blobs", a.blobID[:2], a.blobID+".age")
		if checkPath(path, false) != nil {
			return stage(a.Artifact, "invalid blob file")
		}
		return r.blobs.WithContext(ctx).Get(a.blobID, w)
	})
}

func (r *Reader) decodeContent(ctx context.Context, a selectedArtifact, remaining int64, sealed []byte, compressed io.Reader, readBlob func(io.Writer) error) (Content, error) {
	c := Content{Artifact: a.Artifact}
	limit := min(r.limits.TextBytes, remaining)
	if a.Kind == Binary {
		limit = min(r.limits.BinaryBytes, remaining)
	}
	buf := &boundedBuffer{ctx: ctx, limit: limit}
	if a.Kind == Binary {
		if a.SizeBytes > limit {
			return c, stage(a.Artifact, "total byte limit exceeded")
		}
		buf.limit = a.SizeBytes
		if a.passwordRef != secret.SealedBinaryBackupPasswordRef && a.passwordRef != secret.LegacyBinaryBackupPasswordRef && a.passwordRef != secret.BinaryBackupPasswordRefFor(a.DeviceID) {
			return c, stage(a.Artifact, "unsupported password reference")
		}
		password, err := secret.ResolveBinaryBackupPassword(r.box, a.ID, a.DeviceID, a.passwordRef, sealed)
		if err != nil || password == "" {
			return c, stage(a.Artifact, "cannot resolve recovery password")
		}
		if err := readBlob(buf); err != nil {
			return c, stage(a.Artifact, "blob decryption or byte limit failed")
		}
		if int64(buf.Len()) != a.SizeBytes {
			return c, stage(a.Artifact, "binary size mismatch")
		}
		c.Password = password
	} else {
		dec, err := zstd.NewReader(compressed, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(r.limits.DecoderMemory))
		if err != nil {
			return c, stage(a.Artifact, "cannot initialize text decoder")
		}
		_, err = io.Copy(buf, dec)
		dec.Close()
		if err != nil {
			return c, stage(a.Artifact, "text decoding or byte limit failed")
		}
	}
	c.Data = buf.Bytes()
	c.SizeBytes = int64(len(c.Data))
	hash := sha256.Sum256(c.Data)
	c.SHA256 = hex.EncodeToString(hash[:])
	if a.Kind == Binary && c.SHA256 != a.SHA256 {
		return c, stage(a.Artifact, "binary checksum mismatch")
	}
	if err := ctx.Err(); err != nil {
		return c, err
	}
	return c, nil
}

type boundedBuffer struct {
	bytes.Buffer
	ctx   context.Context
	limit int64
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if err := b.ctx.Err(); err != nil {
		return 0, err
	}
	if int64(len(p)) > b.limit-int64(b.Len()) {
		return 0, errors.New("recovery byte limit exceeded")
	}
	return b.Buffer.Write(p)
}

// Hide Buffer.ReadFrom: io.Copy must pass every byte through the limit check.
func (b *boundedBuffer) ReadFrom(r io.Reader) (int64, error) {
	return io.Copy(struct{ io.Writer }{b}, r)
}
