package recoveryexport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/snapshot"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

const hidden = "NEVER-LOG-FIXTURE-SECRET"

var binaryData = []byte{0, 1, 2, 3, 255, 0, 128, 42}

const plainData = "/system identity set name=winner\n# raw bytes remain ordered\n"

type fixture struct {
	dir, blobID                    string
	plainID, sensitiveID, binaryID int64
}

func require(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func seed(t *testing.T) fixture {
	t.Helper()
	f := fixture{dir: filepath.Join(t.TempDir(), "cold-source")}
	require(t, os.MkdirAll(f.dir, 0700))
	st, err := sqlite.Open(filepath.Join(f.dir, "gonetik.db"))
	require(t, err)
	defer st.Close()
	box, err := secret.LoadOrCreate(filepath.Join(f.dir, "master.key"))
	require(t, err)
	bs, err := blob.New(filepath.Join(f.dir, "blobs"), box)
	require(t, err)
	ctx := context.Background()
	for _, name := range []string{"router-one", "router-two"} {
		_, err := st.CreateDevice(ctx, domain.Device{Name: name, Address: "192.0.2.1"})
		require(t, err)
	}
	for i, body := range []string{"old plain", "same time earlier ID", plainData, hidden, "other device"} {
		device := int64(1)
		if i == 4 {
			device = 2
		}
		h := sha256.Sum256([]byte("canonical " + body))
		id, err := st.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: device, Sensitive: i == 3, SHA256: hex.EncodeToString(h[:]), OSVersion: "7.fixture", Reason: domain.ReasonManual}, snapshot.Compress(body), snapshot.Compress("canonical "+body))
		require(t, err)
		if i == 2 {
			f.plainID = id
		}
		if i == 3 {
			f.sensitiveID = id
		}
	}
	f.blobID, err = blob.NewID()
	require(t, err)
	_, err = bs.Put(f.blobID, bytes.NewReader(binaryData))
	require(t, err)
	h := sha256.Sum256(binaryData)
	f.binaryID, err = st.InsertBinaryBackup(ctx, domain.BinaryBackup{DeviceID: 1, BlobID: f.blobID, SHA256: hex.EncodeToString(h[:]), SizeBytes: int64(len(binaryData)), OSVersion: "7.binary"}, secret.SealedBinaryBackupPasswordRef, nil)
	require(t, err)
	sealed, err := box.Seal([]byte(hidden), secret.BinaryBackupPasswordAAD(f.binaryID))
	require(t, err)
	require(t, st.SetBinaryBackupPassword(ctx, f.binaryID, sealed))
	_, err = st.InsertBinaryBackup(ctx, domain.BinaryBackup{DeviceID: 2, BlobID: f.blobID, SHA256: hex.EncodeToString(h[:]), SizeBytes: int64(len(binaryData)), OSVersion: "7.legacy"}, secret.BinaryBackupPasswordRefFor(2), nil)
	require(t, err)
	require(t, st.Close())
	mutate(t, f.dir, `UPDATE config_snapshots SET taken_at='2026-10-01T00:00:00Z',checked_at='2026-10-02T01:00:00+01:00'; UPDATE config_snapshots SET taken_at='2026-10-03T00:00:00Z',checked_at='' WHERE sensitive=1; UPDATE binary_backups SET taken_at='2026-10-04T00:00:00Z'`)
	return clone(t, f)
}

func mutate(t *testing.T, dir, query string, args ...any) {
	t.Helper()
	db, err := sql.Open("sqlite", strings.Replace(coldURI(filepath.Join(dir, "gonetik.db")), "mode=ro&immutable=1", "mode=rw", 1))
	require(t, err)
	defer db.Close()
	_, err = db.Exec(query, args...)
	require(t, err)
	require(t, db.Close())
}

func hashes(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	require(t, filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			target, err := os.Readlink(path)
			out[rel] = "link:" + target
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		h := sha256.Sum256(b)
		info, err := d.Info()
		if err != nil {
			return err
		}
		out[rel] = fmt.Sprintf("%x/%v", h, info.Mode())
		return nil
	}))
	return out
}

func clone(t *testing.T, f fixture) fixture {
	t.Helper()
	dest := filepath.Join(t.TempDir(), "copy # % with spaces")
	require(t, filepath.WalkDir(f.dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(f.dir, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dest, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0700)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, 0600)
	}))
	f.dir = dest
	return f
}

func open(t *testing.T, f fixture, limits Limits) *Reader {
	t.Helper()
	r, err := OpenColdCopy(f.dir, limits)
	require(t, err)
	t.Cleanup(func() { r.Close() })
	return r
}

func TestReadColdCopySelectedArtifacts(t *testing.T) {
	f := seed(t)
	before := hashes(t, f.dir)
	r := open(t, f, DefaultLimits())
	var got []Content
	devices, err := r.Read(context.Background(), Selection{DeviceIDs: []int64{1}, Kinds: []Kind{Sensitive, Plain, Binary}}, func(c Content) error { got = append(got, c); return nil })
	require(t, err)
	if len(devices) != 1 || devices[0].ID != 1 || devices[0].Name != "router-one" || devices[0].InstanceID == "" {
		t.Fatal("inventory mapping mismatch")
	}
	if len(got) != 3 || got[0].Kind != Binary || got[1].ID != f.plainID || got[2].ID != f.sensitiveID {
		t.Fatal("selected stream/order/ID mismatch")
	}
	if !bytes.Equal(got[0].Data, binaryData) || got[0].Password != hidden || got[0].OSVersion != "7.binary" {
		t.Fatal("binary payload/password/version mismatch")
	}
	if string(got[1].Data) != plainData || string(got[2].Data) != hidden || got[1].Password != "" || got[1].SHA256 == got[1].CanonSHA256 {
		t.Fatal("raw mode-specific payload mismatch")
	}
	if got[1].CheckedAt == nil || got[1].CheckedAt.Format(time.RFC3339) != "2026-10-02T00:00:00Z" || got[2].CheckedAt != nil || got[0].CheckedAt != nil {
		t.Fatal("check-time normalization/null mismatch")
	}
	for _, c := range got {
		h := sha256.Sum256(c.Data)
		if c.SHA256 != hex.EncodeToString(h[:]) || c.SizeBytes != int64(len(c.Data)) || strings.Contains(c.Path, "router-one") {
			t.Fatal("raw checksum/size/numeric path mismatch")
		}
		if strings.Contains(fmt.Sprintf("%+v", c), hidden) {
			t.Fatal("content formatting leaked a secret")
		}
	}
	var order []int64
	devices, err = r.Read(context.Background(), Selection{AllDevices: true, Kinds: []Kind{Binary}}, func(c Content) error {
		order = append(order, c.DeviceID)
		if c.DeviceID == 2 {
			want, err := r.box.DeriveHex("binary-backup-password-v2:2", 24)
			require(t, err)
			if c.Password != want {
				t.Fatal("legacy device password mismatch")
			}
		}
		return nil
	})
	require(t, err)
	if len(devices) != 2 || !reflect.DeepEqual(order, []int64{1, 2}) {
		t.Fatal("all-device mapping/order mismatch")
	}
	require(t, r.Close())
	if !reflect.DeepEqual(before, hashes(t, f.dir)) {
		t.Fatal("cold-copy source changed")
	}
	t.Log("Read two devices and separate plain/sensitive/binary streams; exact bytes, hashes, passwords and source hashes verified.")
}

func TestColdCopyFailuresDoNotMutateOrDisclose(t *testing.T) {
	base := seed(t)
	for _, tc := range []struct {
		name, sql string
		kind      Kind
		change    func(*testing.T, fixture)
		limits    func(*Limits)
	}{
		{name: "missing-stream", sql: "DELETE FROM config_snapshots WHERE device_id=1 AND sensitive=0", kind: Plain},
		{name: "corrupt-text", sql: "UPDATE config_snapshots SET raw_zstd=x'010203'", kind: Plain},
		{name: "compressed-limit", kind: Plain, limits: func(l *Limits) { l.CompressedTextBytes = 2 }},
		{name: "decoded-limit", kind: Plain, limits: func(l *Limits) { l.TextBytes = 4 }},
		{name: "total-limit", kind: Plain, limits: func(l *Limits) { l.TotalBytes = 4 }},
		{name: "decoder-memory-limit", kind: Plain, limits: func(l *Limits) { l.DecoderMemory = 1 }},
		{name: "invalid-time", sql: "UPDATE config_snapshots SET taken_at='" + hidden + "'", kind: Plain},
		{name: "invalid-check-time", sql: "UPDATE config_snapshots SET checked_at='" + hidden + "'", kind: Plain},
		{name: "invalid-canonical-hash", sql: "UPDATE config_snapshots SET canon_sha256='" + hidden + "'", kind: Plain},
		{name: "future-schema", sql: "INSERT INTO schema_migrations VALUES ('future-version','now')", kind: Plain},
		{name: "missing-schema-step", sql: "DELETE FROM schema_migrations WHERE version=(SELECT max(version) FROM schema_migrations)", kind: Plain},
		{name: "missing-table", sql: "DROP TABLE config_snapshots", kind: Plain},
		{name: "unknown-reference", sql: "UPDATE binary_backups SET backup_password_ref='" + hidden + "'", kind: Binary},
		{name: "missing-password", sql: "UPDATE binary_backups SET password_sealed=NULL", kind: Binary},
		{name: "wrong-password-AAD", kind: Binary, change: func(t *testing.T, f fixture) {
			box, err := secret.LoadOrCreate(filepath.Join(f.dir, "master.key"))
			require(t, err)
			sealed, err := box.Seal([]byte(hidden), secret.BinaryBackupPasswordAAD(999))
			require(t, err)
			mutate(t, f.dir, "UPDATE binary_backups SET password_sealed=?", sealed)
		}},
		{name: "empty-password", kind: Binary, change: func(t *testing.T, f fixture) {
			box, err := secret.LoadOrCreate(filepath.Join(f.dir, "master.key"))
			require(t, err)
			sealed, err := box.Seal(nil, secret.BinaryBackupPasswordAAD(f.binaryID))
			require(t, err)
			mutate(t, f.dir, "UPDATE binary_backups SET password_sealed=? WHERE id=?", sealed, f.binaryID)
		}},
		{name: "binary-limit", kind: Binary, limits: func(l *Limits) { l.BinaryBytes = 1 }},
		{name: "binary-total-limit", kind: Binary, limits: func(l *Limits) { l.TotalBytes = 1 }},
		{name: "smaller-size-mismatch", sql: "UPDATE binary_backups SET size_bytes=1", kind: Binary},
		{name: "size-mismatch", sql: "UPDATE binary_backups SET size_bytes=size_bytes+1", kind: Binary},
		{name: "hash-mismatch", sql: "UPDATE binary_backups SET sha256=printf('%064d',0)", kind: Binary},
		{name: "bad-blob-id", sql: "UPDATE binary_backups SET blob_id='../" + hidden + "'", kind: Binary},
		{name: "wrong-key", kind: Binary, change: func(t *testing.T, f fixture) {
			require(t, os.WriteFile(filepath.Join(f.dir, "master.key"), bytes.Repeat([]byte{42}, 32), 0600))
		}},
		{name: "wrong-blob-key", kind: Binary, change: func(t *testing.T, f fixture) {
			key := bytes.Repeat([]byte{43}, 32)
			require(t, os.WriteFile(filepath.Join(f.dir, "master.key"), key, 0600))
			box, err := secret.New(key)
			require(t, err)
			sealed, err := box.Seal([]byte(hidden), secret.BinaryBackupPasswordAAD(f.binaryID))
			require(t, err)
			mutate(t, f.dir, "UPDATE binary_backups SET password_sealed=? WHERE id=?", sealed, f.binaryID)
		}},
		{name: "missing-blob", kind: Binary, change: func(t *testing.T, f fixture) {
			require(t, os.Remove(filepath.Join(f.dir, "blobs", f.blobID[:2], f.blobID+".age")))
		}},
		{name: "excessive-scrypt-header", kind: Binary, change: func(t *testing.T, f fixture) {
			p := filepath.Join(f.dir, "blobs", f.blobID[:2], f.blobID+".age")
			b, err := os.ReadFile(p)
			require(t, err)
			changed := bytes.Replace(b, []byte(" "+strconv.Itoa(blob.WriteWorkFactor)+"\n"), []byte(" 19\n"), 1)
			if bytes.Equal(changed, b) {
				t.Fatal("fixture did not use the producer work factor")
			}
			require(t, os.WriteFile(p, changed, 0600))
		}},
		{name: "truncated-blob", kind: Binary, change: func(t *testing.T, f fixture) {
			p := filepath.Join(f.dir, "blobs", f.blobID[:2], f.blobID+".age")
			b, err := os.ReadFile(p)
			require(t, err)
			require(t, os.WriteFile(p, b[:len(b)-1], 0600))
		}},
		{name: "blob-is-directory", kind: Binary, change: func(t *testing.T, f fixture) {
			p := filepath.Join(f.dir, "blobs", f.blobID[:2], f.blobID+".age")
			require(t, os.Remove(p))
			require(t, os.Mkdir(p, 0700))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := clone(t, base)
			if tc.sql != "" {
				mutate(t, f.dir, tc.sql)
			}
			if tc.change != nil {
				tc.change(t, f)
			}
			before := hashes(t, f.dir)
			limits := DefaultLimits()
			if tc.limits != nil {
				tc.limits(&limits)
			}
			r := open(t, f, limits)
			calls := 0
			_, err := r.Read(context.Background(), Selection{DeviceIDs: []int64{1}, Kinds: []Kind{tc.kind}}, func(Content) error { calls++; return nil })
			if err == nil || calls != 0 {
				t.Fatal("invalid selected artifact reached the visitor")
			}
			if strings.Contains(err.Error(), hidden) {
				t.Fatal("error disclosed fixture secret")
			}
			require(t, r.Close())
			if !reflect.DeepEqual(before, hashes(t, f.dir)) {
				t.Fatal("failed read mutated source")
			}
		})
	}
}

func TestColdCopySelectionAndCancellation(t *testing.T) {
	f := seed(t)
	before := hashes(t, f.dir)
	r := open(t, f, DefaultLimits())
	for _, s := range []Selection{{}, {AllDevices: true}, {DeviceIDs: []int64{1}, AllDevices: true, Kinds: []Kind{Plain}}, {DeviceIDs: []int64{-1}, Kinds: []Kind{Plain}}, {DeviceIDs: []int64{1, 1}, Kinds: []Kind{Plain}}, {DeviceIDs: []int64{1}, Kinds: []Kind{Plain, Plain}}, {DeviceIDs: []int64{1}, Kinds: []Kind{"unknown"}}, {DeviceIDs: []int64{999}, Kinds: []Kind{Plain}}} {
		_, err := r.Read(context.Background(), s, func(Content) error { t.Fatal("invalid selection visited"); return nil })
		if err == nil {
			t.Fatal("invalid selection accepted")
		}
	}
	mutateDir := clone(t, f)
	mutate(t, mutateDir.dir, "DELETE FROM config_snapshots WHERE device_id=2")
	r2 := open(t, mutateDir, DefaultLimits())
	_, err := r2.Read(context.Background(), Selection{AllDevices: true, Kinds: []Kind{Plain}}, func(Content) error { t.Fatal("incomplete selection visited"); return nil })
	if err == nil {
		t.Fatal("missing requested stream omitted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = r.Read(ctx, Selection{DeviceIDs: []int64{1}, Kinds: []Kind{Plain}}, func(Content) error { t.Fatal("cancelled read visited"); return nil })
	if err == nil {
		t.Fatal("cancelled read succeeded")
	}
	ctx, cancel = context.WithCancel(context.Background())
	calls := 0
	_, err = r.Read(ctx, Selection{AllDevices: true, Kinds: []Kind{Plain}}, func(Content) error { calls++; cancel(); return nil })
	if !errors.Is(err, context.Canceled) || calls != 1 {
		t.Fatal("between-artifact cancellation failed")
	}
	failure := errors.New(hidden)
	_, err = r.Read(context.Background(), Selection{DeviceIDs: []int64{1}, Kinds: []Kind{Plain}}, func(Content) error { return failure })
	if !errors.Is(err, failure) || strings.Contains(err.Error(), hidden) {
		t.Fatal("visitor failure lost identity or leaked content")
	}
	require(t, r.Close())
	if !reflect.DeepEqual(before, hashes(t, f.dir)) {
		t.Fatal("selection/cancellation changed source")
	}
}

func TestColdCopyPathsSchemaAndExactLimits(t *testing.T) {
	f := seed(t)
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		t.Run(suffix, func(t *testing.T) {
			c := clone(t, f)
			require(t, os.WriteFile(filepath.Join(c.dir, "gonetik.db"+suffix), nil, 0600))
			if r, err := OpenColdCopy(c.dir, DefaultLimits()); err == nil {
				r.Close()
				t.Fatal("sidecar accepted")
			}
		})
	}
	missing := filepath.Join(t.TempDir(), "missing")
	if _, err := OpenColdCopy(missing, DefaultLimits()); err == nil {
		t.Fatal("missing source accepted")
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatal("missing source created")
	}
	for _, l := range []Limits{{}, {TextBytes: 1, CompressedTextBytes: 1, BinaryBytes: 1, TotalBytes: 1, DecoderMemory: 1 << 63}} {
		if _, err := OpenColdCopy(f.dir, l); err == nil {
			t.Fatal("invalid limits accepted")
		}
	}
	for _, name := range []string{"master.key", "gonetik.db"} {
		t.Run("missing-"+name, func(t *testing.T) {
			c := clone(t, f)
			require(t, os.Remove(filepath.Join(c.dir, name)))
			before := hashes(t, c.dir)
			if _, err := OpenColdCopy(c.dir, DefaultLimits()); err == nil {
				t.Fatal("missing required source accepted")
			}
			if !reflect.DeepEqual(before, hashes(t, c.dir)) {
				t.Fatal("source initialized")
			}
		})
	}
	limits := DefaultLimits()
	limits.TextBytes = int64(len(plainData))
	limits.TotalBytes = int64(len(plainData))
	r := open(t, f, limits)
	_, err := r.Read(context.Background(), Selection{DeviceIDs: []int64{1}, Kinds: []Kind{Plain}}, func(c Content) error {
		if string(c.Data) != plainData {
			t.Fatal("exact budget changed payload")
		}
		return nil
	})
	require(t, err)
	if _, err := r.db.Exec("CREATE TABLE forbidden (n INTEGER)"); err == nil {
		t.Fatal("read-only database allowed a write")
	}
	// Even a sidecar appearing after Open is refused before reading.
	require(t, os.WriteFile(filepath.Join(f.dir, "gonetik.db-wal"), nil, 0600))
	_, err = r.Read(context.Background(), Selection{DeviceIDs: []int64{1}, Kinds: []Kind{Plain}}, func(Content) error { t.Fatal("sidecar source visited"); return nil })
	if err == nil {
		t.Fatal("late sidecar accepted")
	}
}

func TestColdCopyRejectsLinkedSources(t *testing.T) {
	f := seed(t)
	link := filepath.Join(t.TempDir(), "linked-copy")
	if err := os.Symlink(f.dir, link); err != nil {
		if runtime.GOOS != "windows" {
			t.Fatal(err)
		}
		t.Skip("symlinks unavailable on this Windows host")
	}
	if r, err := OpenColdCopy(link, DefaultLimits()); err == nil {
		r.Close()
		t.Fatal("linked root accepted")
	}
	for _, name := range []string{"master.key", "gonetik.db", "blobs"} {
		t.Run(name, func(t *testing.T) {
			c := clone(t, f)
			p := filepath.Join(c.dir, name)
			if name == "blobs" {
				require(t, os.RemoveAll(p))
			} else {
				require(t, os.Remove(p))
			}
			require(t, os.Symlink(filepath.Join(f.dir, name), p))
			if r, err := OpenColdCopy(c.dir, DefaultLimits()); err == nil {
				r.Close()
				t.Fatal("linked source accepted")
			}
		})
	}
	c := clone(t, f)
	p := filepath.Join(c.dir, "blobs", c.blobID[:2], c.blobID+".age")
	require(t, os.Remove(p))
	require(t, os.Symlink(filepath.Join(f.dir, "blobs", f.blobID[:2], f.blobID+".age"), p))
	r := open(t, c, DefaultLimits())
	_, err := r.Read(context.Background(), Selection{DeviceIDs: []int64{1}, Kinds: []Kind{Binary}}, func(Content) error { t.Fatal("linked blob visited"); return nil })
	if err == nil {
		t.Fatal("linked blob accepted")
	}
}

func TestColdCopyLegacyFleetPasswordAndExactBinaryBudget(t *testing.T) {
	f := seed(t)
	mutate(t, f.dir, "UPDATE binary_backups SET backup_password_ref=? WHERE device_id=2", secret.LegacyBinaryBackupPasswordRef)
	before := hashes(t, f.dir)
	limits := DefaultLimits()
	limits.BinaryBytes = int64(len(binaryData))
	limits.TotalBytes = int64(len(binaryData))
	r := open(t, f, limits)
	want, err := r.box.DeriveHex("binary-backup-password-v1", 24)
	require(t, err)
	_, err = r.Read(context.Background(), Selection{DeviceIDs: []int64{2}, Kinds: []Kind{Binary}}, func(c Content) error {
		if c.Password != want || !bytes.Equal(c.Data, binaryData) {
			t.Fatal("legacy fleet recovery mismatch")
		}
		return nil
	})
	require(t, err)
	require(t, r.Close())
	if !reflect.DeepEqual(before, hashes(t, f.dir)) {
		t.Fatal("legacy read changed source")
	}
}
