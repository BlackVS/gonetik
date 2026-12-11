package recoveryexport

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/BlackVS/gonetik/internal/snapshot"
)

func archiveOptions(t *testing.T, id *age.X25519Identity) ArchiveOptions {
	t.Helper()
	return ArchiveOptions{OutputPath: filepath.Join(t.TempDir(), "recovery.tar.age"), Recipient: id.Recipient().String(), ProducerVersion: "v.fixture", Limits: DefaultArchiveLimits()}
}

func archiveIdentity(t *testing.T) *age.X25519Identity {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	require(t, err)
	return id
}

func unpackArchive(t *testing.T, path string, id *age.X25519Identity) (map[string][]byte, []string) {
	t.Helper()
	cipher, err := os.ReadFile(path)
	require(t, err)
	if bytes.Contains(cipher, []byte(hidden)) || bytes.Contains(cipher, []byte(plainData)) {
		t.Fatal("plaintext in ciphertext file")
	}
	r, err := age.Decrypt(bytes.NewReader(cipher), id)
	require(t, err)
	plain, err := io.ReadAll(r)
	require(t, err)
	if bytes.Contains(plain, []byte("UNRELATED-CREDENTIAL-ONLY")) {
		t.Fatal("unrelated service credential included")
	}
	tr := tar.NewReader(bytes.NewReader(plain))
	members := map[string][]byte{}
	var order []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		require(t, err)
		if h.Typeflag != tar.TypeReg || h.Mode != 0600 || strings.Contains(h.Name, "..") || strings.HasPrefix(h.Name, "/") {
			t.Fatal("unsafe archive member")
		}
		b, err := io.ReadAll(tr)
		require(t, err)
		if int64(len(b)) != h.Size {
			t.Fatal("member length mismatch")
		}
		if _, ok := members[h.Name]; ok {
			t.Fatal("duplicate member")
		}
		members[h.Name] = b
		order = append(order, h.Name)
	}
	return members, order
}

func TestWriteArchiveRoundTrip(t *testing.T) {
	f := seed(t)
	mutate(t, f.dir, "INSERT INTO credentials(name,username,secret_ciphertext,created_at,updated_at) VALUES ('unused','not-exported',?,'now','now')", []byte("UNRELATED-CREDENTIAL-ONLY"))
	before := hashes(t, f.dir)
	r := open(t, f, DefaultLimits())
	id := archiveIdentity(t)
	o := archiveOptions(t, id)
	o.IncludeSelection = true
	started := time.Now()
	result, err := r.WriteArchive(context.Background(), Selection{DeviceIDs: []int64{1}, Kinds: []Kind{Sensitive, Plain, Binary}}, o)
	require(t, err)
	if result.Path != o.OutputPath || result.DeviceCount != 1 || result.ArtifactCount != 3 {
		t.Fatal("archive summary mismatch")
	}
	cipher, err := os.ReadFile(o.OutputPath)
	require(t, err)
	h := sha256.Sum256(cipher)
	if result.SHA256 != hex.EncodeToString(h[:]) || result.CiphertextBytes != int64(len(cipher)) {
		t.Fatal("ciphertext summary hash/size mismatch")
	}
	members, order := unpackArchive(t, o.OutputPath, id)
	want := []string{"devices/1/binary-1.backup", "devices/1/plain-3.rsc", "devices/1/sensitive-4.rsc", "manifest.json", "passwords.json"}
	if !reflect.DeepEqual(order, want) {
		t.Fatal("member order or numeric mapping mismatch")
	}
	if !bytes.Equal(members[want[0]], binaryData) || string(members[want[1]]) != plainData || string(members[want[2]]) != hidden {
		t.Fatal("artifact bytes changed")
	}
	var manifest struct {
		Version   int       `json:"version"`
		Created   time.Time `json:"created_at"`
		Producer  string    `json:"producer_version"`
		Selection struct {
			All   bool     `json:"all_devices"`
			IDs   []int64  `json:"device_ids"`
			Kinds []string `json:"kinds"`
		} `json:"selection"`
		Devices []struct {
			ID       int64  `json:"id"`
			Instance string `json:"instance_id"`
			Name     string `json:"name"`
			Address  string `json:"address"`
		} `json:"devices"`
		Artifacts []struct {
			DeviceID int64      `json:"device_id"`
			ID       int64      `json:"artifact_id"`
			Kind     string     `json:"kind"`
			Path     string     `json:"path"`
			Size     int64      `json:"size_bytes"`
			SHA      string     `json:"sha256"`
			Canon    string     `json:"canon_sha256"`
			Taken    time.Time  `json:"taken_at"`
			Checked  *time.Time `json:"checked_at"`
			OS       string     `json:"os_version"`
		} `json:"artifacts"`
	}
	require(t, json.Unmarshal(members["manifest.json"], &manifest))
	if manifest.Version != 1 || manifest.Producer != "v.fixture" || manifest.Created.Before(started) || manifest.Created.After(time.Now()) || manifest.Created.Location() != time.UTC {
		t.Fatal("manifest header mismatch")
	}
	if manifest.Selection.All || !reflect.DeepEqual(manifest.Selection.IDs, []int64{1}) || !reflect.DeepEqual(manifest.Selection.Kinds, []string{"binary", "plain", "sensitive"}) {
		t.Fatal("explicit selection changed")
	}
	if len(manifest.Devices) != 1 || manifest.Devices[0].ID != 1 || manifest.Devices[0].Instance == "" || manifest.Devices[0].Name != "router-one" || manifest.Devices[0].Address != "192.0.2.1" {
		t.Fatal("inventory mapping mismatch")
	}
	if len(manifest.Artifacts) != 3 {
		t.Fatal("manifest artifact count mismatch")
	}
	if len(result.Selection) != len(manifest.Artifacts) {
		t.Fatal("public receipt omitted artifacts")
	}
	for i, a := range manifest.Artifacts {
		got := result.Selection[i]
		if got.DeviceID != a.DeviceID || got.ArtifactID != a.ID || string(got.Kind) != a.Kind || !got.TakenAt.Equal(a.Taken) || !reflect.DeepEqual(got.CheckedAt, a.Checked) {
			t.Fatal("receipt differs from encrypted manifest", got, a)
		}
	}
	for _, a := range manifest.Artifacts {
		b, ok := members[a.Path]
		if !ok {
			t.Fatal("manifest points to missing member")
		}
		h := sha256.Sum256(b)
		if a.DeviceID != 1 || a.Size != int64(len(b)) || a.SHA != hex.EncodeToString(h[:]) || a.Taken.IsZero() {
			t.Fatal("manifest recovery data mismatch")
		}
		if a.Kind == "plain" && (a.Checked == nil || a.Canon == a.SHA || a.OS != "7.fixture") {
			t.Fatal("plain metadata mismatch")
		}
		if a.Kind == "sensitive" && a.Checked != nil {
			t.Fatal("unknown check time was invented")
		}
		if a.Kind == "binary" && (a.OS != "7.binary" || a.Canon != "" || a.Checked != nil) {
			t.Fatal("binary metadata mismatch")
		}
	}
	var passwords struct {
		Version int `json:"version"`
		Backups []struct {
			DeviceID int64  `json:"device_id"`
			ID       int64  `json:"backup_id"`
			Path     string `json:"path"`
			Password string `json:"password"`
		} `json:"backups"`
	}
	require(t, json.Unmarshal(members["passwords.json"], &passwords))
	if passwords.Version != 1 || len(passwords.Backups) != 1 || passwords.Backups[0].DeviceID != 1 || passwords.Backups[0].ID != f.binaryID || passwords.Backups[0].Path != want[0] || passwords.Backups[0].Password != hidden {
		t.Fatal("password mapping mismatch")
	}
	entries, err := os.ReadDir(filepath.Dir(o.OutputPath))
	require(t, err)
	if len(entries) != 1 {
		t.Fatal("temporary workspace remained")
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(o.OutputPath)
		require(t, err)
		if info.Mode().Perm() != 0600 {
			t.Fatal("final archive permissions are not private")
		}
	}
	wrong := archiveIdentity(t)
	if _, err := age.Decrypt(bytes.NewReader(cipher), wrong); err == nil {
		t.Fatal("wrong recipient opened archive")
	}
	truncated := cipher[:len(cipher)-1]
	dec, err := age.Decrypt(bytes.NewReader(truncated), id)
	if err == nil {
		_, err = io.ReadAll(dec)
	}
	if err == nil {
		t.Fatal("truncated archive authenticated")
	}
	require(t, r.Close())
	if !reflect.DeepEqual(before, hashes(t, f.dir)) {
		t.Fatal("archive creation changed source")
	}
}

func TestWriteArchivePlainOnly(t *testing.T) {
	f := seed(t)
	r := open(t, f, DefaultLimits())
	id := archiveIdentity(t)
	o := archiveOptions(t, id)
	result, err := r.WriteArchive(context.Background(), Selection{AllDevices: true, Kinds: []Kind{Plain}}, o)
	require(t, err)
	members, order := unpackArchive(t, o.OutputPath, id)
	if result.DeviceCount != 2 || result.ArtifactCount != 2 || len(order) != 3 {
		t.Fatal("plain all-device export mismatch")
	}
	if _, ok := members["passwords.json"]; ok {
		t.Fatal("password index included for plain-only selection")
	}
	for _, b := range members {
		if bytes.Contains(b, []byte(hidden)) {
			t.Fatal("unselected sensitive data included")
		}
	}
}

type faultArchiveFile struct {
	*os.File
	failWrite, failSync, failClose bool
	maxWrite, written              int64
	onSync                         func()
	synced, closed                 bool
}

func (f *faultArchiveFile) Write(p []byte) (int, error) {
	if f.failWrite || (f.maxWrite > 0 && f.written+int64(len(p)) > f.maxWrite) {
		return 0, errors.New(hidden)
	}
	n, err := f.File.Write(p)
	f.written += int64(n)
	return n, err
}
func (f *faultArchiveFile) Sync() error {
	if f.onSync != nil {
		f.onSync()
	}
	if f.failSync {
		return errors.New(hidden)
	}
	err := f.File.Sync()
	f.synced = err == nil
	return err
}
func (f *faultArchiveFile) Close() error {
	err := f.File.Close()
	f.closed = true
	if f.failClose {
		return errors.New(hidden)
	}
	return err
}

func TestWriteArchiveFailuresDoNotPublish(t *testing.T) {
	base := seed(t)
	id := archiveIdentity(t)
	for _, tc := range []struct {
		name   string
		modify func(*testing.T, fixture, *ArchiveOptions, *archiveOps, *faultArchiveFile, context.CancelFunc)
		want   string
	}{
		{name: "create", modify: func(t *testing.T, f fixture, o *ArchiveOptions, ops *archiveOps, ff *faultArchiveFile, cancel context.CancelFunc) {
			ops.create = func(string) (archiveFile, error) { return nil, errors.New(hidden) }
		}},
		{name: "restrict", modify: func(t *testing.T, f fixture, o *ArchiveOptions, ops *archiveOps, ff *faultArchiveFile, cancel context.CancelFunc) {
			ops.restrict = func(string) error { return errors.New(hidden) }
		}},
		{name: "initial-write", modify: func(t *testing.T, f fixture, o *ArchiveOptions, ops *archiveOps, ff *faultArchiveFile, cancel context.CancelFunc) {
			ff.failWrite = true
		}},
		{name: "encryption-close-write", modify: func(t *testing.T, f fixture, o *ArchiveOptions, ops *archiveOps, ff *faultArchiveFile, cancel context.CancelFunc) {
			ff.maxWrite = 300
		}, want: "finish archive encryption"},
		{name: "sync", modify: func(t *testing.T, f fixture, o *ArchiveOptions, ops *archiveOps, ff *faultArchiveFile, cancel context.CancelFunc) {
			ff.failSync = true
		}},
		{name: "close", modify: func(t *testing.T, f fixture, o *ArchiveOptions, ops *archiveOps, ff *faultArchiveFile, cancel context.CancelFunc) {
			ff.failClose = true
		}},
		{name: "unsupported-link", modify: func(t *testing.T, f fixture, o *ArchiveOptions, ops *archiveOps, ff *faultArchiveFile, cancel context.CancelFunc) {
			ops.link = func(string, string) error { return errors.New(hidden) }
		}},
		{name: "cancel-before", modify: func(t *testing.T, f fixture, o *ArchiveOptions, ops *archiveOps, ff *faultArchiveFile, cancel context.CancelFunc) {
			cancel()
		}},
		{name: "cancel-after-sync", modify: func(t *testing.T, f fixture, o *ArchiveOptions, ops *archiveOps, ff *faultArchiveFile, cancel context.CancelFunc) {
			ff.onSync = cancel
		}},
		{name: "header-byte-limit", modify: func(t *testing.T, f fixture, o *ArchiveOptions, ops *archiveOps, ff *faultArchiveFile, cancel context.CancelFunc) {
			o.Limits.CiphertextBytes = 1
		}},
		{name: "final-byte-limit", modify: func(t *testing.T, f fixture, o *ArchiveOptions, ops *archiveOps, ff *faultArchiveFile, cancel context.CancelFunc) {
			o.Limits.CiphertextBytes = 400
		}},
		{name: "index-byte-limit", modify: func(t *testing.T, f fixture, o *ArchiveOptions, ops *archiveOps, ff *faultArchiveFile, cancel context.CancelFunc) {
			o.Limits.IndexBytes = 512
		}},
		{name: "corrupt-text", modify: func(t *testing.T, f fixture, o *ArchiveOptions, ops *archiveOps, ff *faultArchiveFile, cancel context.CancelFunc) {
			mutate(t, f.dir, "UPDATE config_snapshots SET raw_zstd=x'010203'")
		}},
		{name: "invalid-index-utf8", modify: func(t *testing.T, f fixture, o *ArchiveOptions, ops *archiveOps, ff *faultArchiveFile, cancel context.CancelFunc) {
			mutate(t, f.dir, "UPDATE devices SET name=CAST(x'FF' AS TEXT) WHERE id=1")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := clone(t, base)
			o := archiveOptions(t, id)
			ops := defaultArchiveOps()
			ff := &faultArchiveFile{}
			ops.create = func(path string) (archiveFile, error) {
				file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
				ff.File = file
				return ff, err
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			tc.modify(t, f, &o, &ops, ff, cancel)
			before := hashes(t, f.dir)
			r := open(t, f, DefaultLimits())
			result, err := r.writeArchive(ctx, Selection{DeviceIDs: []int64{1}, Kinds: []Kind{Plain}}, o, ops)
			if err == nil || !reflect.DeepEqual(result, ArchiveResult{}) {
				t.Fatal("failure reported a completed archive")
			}
			if strings.Contains(err.Error(), hidden) {
				t.Fatal("failure disclosed internal error text")
			}
			if tc.want != "" && !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("wrong failure stage: %v", err)
			}
			entries, e := os.ReadDir(filepath.Dir(o.OutputPath))
			require(t, e)
			if len(entries) != 0 {
				t.Fatal("failed output or encrypted temporary workspace remained")
			}
			require(t, r.Close())
			if !reflect.DeepEqual(before, hashes(t, f.dir)) {
				t.Fatal("failure changed source")
			}
		})
	}
}

func TestWriteArchiveCommitAndDestinationRace(t *testing.T) {
	base := seed(t)
	id := archiveIdentity(t)
	for _, race := range []bool{false, true} {
		t.Run(map[bool]string{false: "commit-after-close", true: "concurrent-destination"}[race], func(t *testing.T) {
			f := clone(t, base)
			r := open(t, f, DefaultLimits())
			o := archiveOptions(t, id)
			ops := defaultArchiveOps()
			var file *faultArchiveFile
			ops.create = func(p string) (archiveFile, error) {
				f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
				file = &faultArchiveFile{File: f}
				return file, err
			}
			ops.link = func(old, new string) error {
				if !file.synced || !file.closed {
					t.Fatal("published before sync and close")
				}
				if race {
					require(t, os.WriteFile(new, []byte("other-writer"), 0600))
				}
				return os.Link(old, new)
			}
			_, err := r.writeArchive(context.Background(), Selection{DeviceIDs: []int64{1}, Kinds: []Kind{Plain}}, o, ops)
			if race {
				if err == nil {
					t.Fatal("destination race succeeded")
				}
				b, e := os.ReadFile(o.OutputPath)
				require(t, e)
				if string(b) != "other-writer" {
					t.Fatal("other writer's destination replaced")
				}
			} else {
				require(t, err)
				unpackArchive(t, o.OutputPath, id)
			}
			entries, e := os.ReadDir(filepath.Dir(o.OutputPath))
			require(t, e)
			if len(entries) != 1 {
				t.Fatal("temporary output remained")
			}
		})
	}
}

func TestWriteArchiveRejectsOptionsAndPaths(t *testing.T) {
	f := seed(t)
	r := open(t, f, DefaultLimits())
	id := archiveIdentity(t)
	for _, tc := range []struct {
		name   string
		change func(*ArchiveOptions)
	}{
		{"missing-recipient", func(o *ArchiveOptions) { o.Recipient = "" }},
		{"private-identity", func(o *ArchiveOptions) { o.Recipient = id.String() }},
		{"missing-producer", func(o *ArchiveOptions) { o.ProducerVersion = "" }},
		{"invalid-producer", func(o *ArchiveOptions) { o.ProducerVersion = string([]byte{255}) }},
		{"zero-cipher-limit", func(o *ArchiveOptions) { o.Limits.CiphertextBytes = 0 }},
		{"zero-index-limit", func(o *ArchiveOptions) { o.Limits.IndexBytes = 0 }},
		{"missing-path", func(o *ArchiveOptions) { o.OutputPath = "" }},
		{"inside-source", func(o *ArchiveOptions) { o.OutputPath = filepath.Join(f.dir, "recovery.age") }},
		{"missing-parent", func(o *ArchiveOptions) {
			o.OutputPath = filepath.Join(filepath.Dir(o.OutputPath), "missing", "file.age")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := archiveOptions(t, id)
			originalParent := filepath.Dir(o.OutputPath)
			tc.change(&o)
			before := hashes(t, f.dir)
			_, err := r.WriteArchive(context.Background(), Selection{AllDevices: true, Kinds: []Kind{Plain}}, o)
			if err == nil || strings.Contains(err.Error(), id.String()) {
				t.Fatal("invalid option accepted or identity disclosed")
			}
			entries, e := os.ReadDir(originalParent)
			require(t, e)
			if len(entries) != 0 {
				t.Fatal("invalid options created output")
			}
			if !reflect.DeepEqual(before, hashes(t, f.dir)) {
				t.Fatal("invalid options changed source")
			}
		})
	}
	o := archiveOptions(t, id)
	require(t, os.WriteFile(o.OutputPath, []byte("keep-existing"), 0600))
	_, err := r.WriteArchive(context.Background(), Selection{AllDevices: true, Kinds: []Kind{Plain}}, o)
	if err == nil {
		t.Fatal("existing destination accepted")
	}
	b, err := os.ReadFile(o.OutputPath)
	require(t, err)
	if string(b) != "keep-existing" {
		t.Fatal("existing destination replaced")
	}
}

func TestWriteArchiveDiscardsEarlierArtifacts(t *testing.T) {
	f := seed(t)
	mutate(t, f.dir, "UPDATE config_snapshots SET raw_zstd=x'010203' WHERE device_id=1 AND sensitive=0")
	before := hashes(t, f.dir)
	r := open(t, f, DefaultLimits())
	id := archiveIdentity(t)
	o := archiveOptions(t, id)
	_, err := r.WriteArchive(context.Background(), Selection{DeviceIDs: []int64{1}, Kinds: []Kind{Binary, Plain}}, o)
	if err == nil {
		t.Fatal("partial selection published")
	}
	entries, e := os.ReadDir(filepath.Dir(o.OutputPath))
	require(t, e)
	if len(entries) != 0 {
		t.Fatal("partial archive remained")
	}
	require(t, r.Close())
	if !reflect.DeepEqual(before, hashes(t, f.dir)) {
		t.Fatal("partial failure changed source")
	}
}

func TestWriteArchiveFaultDuringPayload(t *testing.T) {
	f := seed(t)
	mutate(t, f.dir, "UPDATE config_snapshots SET raw_zstd=? WHERE device_id=1 AND sensitive=0", snapshot.Compress(strings.Repeat(hidden, 10000)))
	r := open(t, f, DefaultLimits())
	id := archiveIdentity(t)
	o := archiveOptions(t, id)
	ops := defaultArchiveOps()
	ops.create = func(p string) (archiveFile, error) {
		file, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		return &faultArchiveFile{File: file, maxWrite: 300}, err
	}
	_, err := r.writeArchive(context.Background(), Selection{DeviceIDs: []int64{1}, Kinds: []Kind{Plain}}, o, ops)
	if err == nil || !strings.Contains(err.Error(), "cannot write encrypted artifact") {
		t.Fatalf("payload fault not propagated: %v", err)
	}
	entries, e := os.ReadDir(filepath.Dir(o.OutputPath))
	require(t, e)
	if len(entries) != 0 {
		t.Fatal("payload failure left an archive")
	}
}

func TestWriteArchiveFaultDuringTarClose(t *testing.T) {
	f := seed(t)
	// The body and manifest end just below an age chunk boundary. The tar
	// trailer crosses it, making the real output fail during tar.Close.
	mutate(t, f.dir, "UPDATE config_snapshots SET raw_zstd=? WHERE device_id=1 AND sensitive=0", snapshot.Compress(strings.Repeat("x", 62500)))
	r := open(t, f, DefaultLimits())
	o := archiveOptions(t, archiveIdentity(t))
	ops := defaultArchiveOps()
	ops.create = func(p string) (archiveFile, error) {
		file, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		return &faultArchiveFile{File: file, maxWrite: 300}, err
	}
	_, err := r.writeArchive(context.Background(), Selection{DeviceIDs: []int64{1}, Kinds: []Kind{Plain}}, o, ops)
	if err == nil || !strings.Contains(err.Error(), "finish archive tar stream") {
		t.Fatalf("tar close fault not propagated: %v", err)
	}
	entries, e := os.ReadDir(filepath.Dir(o.OutputPath))
	require(t, e)
	if len(entries) != 0 {
		t.Fatal("tar close failure left an archive")
	}
}

func TestWriteArchiveRejectsLinkedOutputParent(t *testing.T) {
	f := seed(t)
	link := filepath.Join(t.TempDir(), "source-alias")
	if err := os.Symlink(f.dir, link); err != nil {
		if runtime.GOOS != "windows" {
			t.Fatal(err)
		}
		t.Skip("symlinks unavailable on this Windows host")
	}
	before := hashes(t, f.dir)
	r := open(t, f, DefaultLimits())
	o := archiveOptions(t, archiveIdentity(t))
	o.OutputPath = filepath.Join(link, "must-not-write.age")
	_, err := r.WriteArchive(context.Background(), Selection{AllDevices: true, Kinds: []Kind{Plain}}, o)
	if err == nil {
		t.Fatal("linked output parent accepted")
	}
	require(t, r.Close())
	if !reflect.DeepEqual(before, hashes(t, f.dir)) {
		t.Fatal("linked output changed source")
	}
}
