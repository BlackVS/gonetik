package recoveryexport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/capturework"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/snapshot"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

type captureProfile struct {
	Devices, TextBytes, BinaryBytes int
	Certificates                    bool
}

var captureProfiles = map[string]captureProfile{
	"ci":           {2, 16 << 10, 0, false},
	"text-fleet":   {256, 64 << 10, 0, false},
	"mixed":        {8, 64 << 10, 512 << 10, true},
	"large-binary": {2, 64 << 10, 16 << 20, false},
}

type captureMeasurement struct {
	PublicationOverlapMS                       float64
	BaselineHeap                               uint64
	Profile                                    string
	Fixture                                    captureProfile
	PreparationMS, AssemblyMS, SnapshotWriteMS float64
	PublisherWaitMS, PublisherWorkMS           float64
	StagedBytes, CiphertextBytes, WALBytes     int64
	PreparationHeap, AssemblyHeap              uint64
}

// The sampler covers the complete phase, including concurrent publication.
// It is sampled HeapAlloc, not RSS, an allocation total, or an exact peak.
func measureHeap() func() uint64 {
	stop, done := make(chan struct{}), make(chan uint64, 1)
	go func() {
		var peak uint64
		sample := func() { var m runtime.MemStats; runtime.ReadMemStats(&m); peak = max(peak, m.HeapAlloc) }
		ticker := time.NewTicker(time.Millisecond)
		defer ticker.Stop()
		for {
			sample()
			select {
			case <-stop:
				sample()
				done <- peak
				return
			case <-ticker.C:
			}
		}
	}()
	return func() uint64 { close(stop); return <-done }
}

func measurementBytes(n int) []byte {
	b := make([]byte, (n+1)/2)
	_, _ = rand.New(rand.NewSource(1)).Read(b)
	return []byte(hex.EncodeToString(b)[:n])
}

func measurementFixture(t *testing.T, profile captureProfile) (fixture, []byte, []byte) {
	t.Helper()
	f := seedCertificates(t)
	// Store.Open's ordinary fixture path does not need URI metacharacters.
	dir := filepath.Join(filepath.Dir(f.dir), "measurement-source")
	require(t, os.Rename(f.dir, dir))
	f.dir = dir
	mutate(t, dir, "DELETE FROM config_snapshots; DELETE FROM binary_backups")
	st, err := sqlite.Open(filepath.Join(dir, "gonetik.db"))
	require(t, err)
	defer st.Close()
	box, err := secret.LoadOrCreate(filepath.Join(dir, "master.key"))
	require(t, err)
	bs, err := blob.NewOwned(filepath.Join(dir, "blobs"), box, st.BlobWork)
	require(t, err)
	text, binary := measurementBytes(profile.TextBytes), measurementBytes(profile.BinaryBytes)
	textHash, binaryHash := sha256.Sum256(text), sha256.Sum256(binary)
	compressed := snapshot.Compress(string(text))
	for i := 1; i <= profile.Devices; i++ {
		if i > 2 {
			_, err = st.CreateDevice(context.Background(), domain.Device{Name: fmt.Sprintf("fixture-%d", i), Address: "192.0.2.1"})
			require(t, err)
		}
		_, err = st.InsertSnapshot(context.Background(), domain.ConfigSnapshot{DeviceID: int64(i), SHA256: hex.EncodeToString(textHash[:]), Reason: domain.ReasonManual}, compressed, compressed)
		require(t, err)
		if len(binary) > 0 {
			f.blobID, err = blob.NewID()
			require(t, err)
			_, err = bs.Put(f.blobID, bytes.NewReader(binary))
			require(t, err)
			_, err = st.InsertBinaryBackup(context.Background(), domain.BinaryBackup{DeviceID: int64(i), BlobID: f.blobID, SHA256: hex.EncodeToString(binaryHash[:]), SizeBytes: int64(len(binary))}, secret.BinaryBackupPasswordRefFor(int64(i)), nil)
			require(t, err)
		}
	}
	return f, text, binary
}

type measurementPublication struct {
	wait, work        time.Duration
	started, finished time.Time
	err               error
}

func publishMeasurement(ctx context.Context, st *sqlite.Store, box *secret.Box, bs *blob.Store, data []byte, started chan<- struct{}) (out measurementPublication) {
	start := time.Now()
	close(started)
	ctx, release, err := st.AcquireArtifacts(ctx, true)
	out.wait = time.Since(start)
	if err != nil {
		out.err = err
		return
	}
	defer release()
	start = time.Now()
	out.started = start
	defer func() { out.finished = time.Now(); out.work = out.finished.Sub(start) }()
	id, err := blob.NewID()
	if err == nil {
		err = st.ReserveBinaryBlob(ctx, id)
	}
	if err == nil {
		_, err = bs.WithContext(ctx).Put(id, bytes.NewReader(data))
	}
	if err == nil {
		sum := sha256.Sum256(data)
		_, err = st.PublishBinaryBackup(ctx, domain.BinaryBackup{DeviceID: 1, BlobID: id, SHA256: hex.EncodeToString(sum[:]), SizeBytes: int64(len(data)), Reason: string(domain.ReasonManual)}, func(id int64) ([]byte, error) {
			return box.Seal([]byte("synthetic-new-password"), secret.BinaryBackupPasswordAAD(id))
		})
	}
	out.err = err
	return
}

func TestCaptureFullPath(t *testing.T) {
	name := os.Getenv("GONETIK_CAPTURE_PROFILE")
	if name == "" {
		name = "ci"
	}
	profile, ok := captureProfiles[name]
	if !ok {
		t.Fatal("unknown synthetic capture profile")
	}
	f, originalText, originalBinary := measurementFixture(t, profile)
	st, err := sqlite.Open(filepath.Join(f.dir, "gonetik.db"))
	require(t, err)
	defer st.Close()
	box, err := secret.LoadOrCreate(filepath.Join(f.dir, "master.key"))
	require(t, err)
	bs, err := blob.NewOwned(filepath.Join(f.dir, "blobs"), box, st.BlobWork)
	require(t, err)
	selection := Selection{AllDevices: true, Kinds: []Kind{Plain}}
	if profile.BinaryBytes > 0 {
		selection.Kinds = append(selection.Kinds, Binary)
	}
	cs := CertificateSelection{Ordinary: &selection}
	if profile.Certificates {
		cs.OperationIDs = []string{publicOperation, privateOperation}
	}
	limits := fixtureCaptureLimits()
	limits.ArtifactCount = 1024
	limits.Workspace = capturework.Limits{SourceBytes: 256 << 20, OutputBytes: 256 << 20, InstanceBytes: 512 << 20, Entries: 1024}
	limits.PreparationTimeout, limits.AssemblyTimeout = 2*time.Minute, 2*time.Minute
	limits.WALBytes = 64 << 20
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	publicationCtx := ctx
	var workers sync.WaitGroup
	defer workers.Wait()
	defer cancel()
	published := make(chan measurementPublication, 1)
	newBinary := measurementBytes(512 << 10)
	newText := snapshot.Compress("newly published configuration")
	newHash := sha256.Sum256([]byte("newly published configuration"))
	measurement := captureMeasurement{Profile: name, Fixture: profile}
	runtime.GC()
	var baseline runtime.MemStats
	runtime.ReadMemStats(&baseline)
	measurement.BaselineHeap = baseline.HeapAlloc
	stop := measureHeap()
	start := time.Now()
	p, err := prepareSourceAtSnapshot(ctx, f.dir, cs, limits, func(ctx context.Context) error {
		started := make(chan struct{})
		workers.Add(1)
		go func() {
			defer workers.Done()
			published <- publishMeasurement(publicationCtx, st, box, bs, newBinary, started)
		}()
		<-started
		writeStart := time.Now()
		_, e := st.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: 1, SHA256: hex.EncodeToString(newHash[:]), Reason: domain.ReasonManual}, newText, newText)
		measurement.SnapshotWriteMS = float64(time.Since(writeStart).Microseconds()) / 1000
		if info, e := os.Stat(filepath.Join(f.dir, "gonetik.db-wal")); e == nil {
			measurement.WALBytes = info.Size()
		}
		select {
		case result := <-published:
			return fmt.Errorf("exclusive publisher completed while snapshot guard held: %v", result.err)
		default:
		}
		return e
	})
	measurement.PreparationMS = float64(time.Since(start).Microseconds()) / 1000
	measurement.PreparationHeap = stop()
	require(t, err)
	defer p.Close()
	require(t, filepath.WalkDir(filepath.Join(f.dir, ".gonetik-captures-v1"), func(path string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if d.IsDir() {
			return nil
		}
		info, e := d.Info()
		if e == nil {
			measurement.StagedBytes += info.Size()
		}
		return e
	}))
	identity := archiveIdentity(t)
	options := archiveOptions(t, identity)
	stop = measureHeap()
	start = time.Now()
	assemblyStart := start
	var result ArchiveResult
	if profile.Certificates {
		result, err = p.archiveWriter().writeCertificateArchive(ctx, cs, limits.CertificateBytes, options, defaultArchiveOps())
	} else {
		result, err = p.archiveWriter().writeArchive(ctx, selection, options, defaultArchiveOps())
	}
	measurement.AssemblyMS = float64(time.Since(start).Microseconds()) / 1000
	assemblyEnd := time.Now()
	measurement.AssemblyHeap = stop()
	require(t, err)
	measurement.CiphertextBytes = result.CiphertextBytes
	publication := <-published
	require(t, publication.err)
	measurement.PublisherWaitMS = float64(publication.wait.Microseconds()) / 1000
	measurement.PublisherWorkMS = float64(publication.work.Microseconds()) / 1000
	if publication.started.After(assemblyStart) {
		assemblyStart = publication.started
	}
	if publication.finished.Before(assemblyEnd) {
		assemblyEnd = publication.finished
	}
	if assemblyEnd.After(assemblyStart) {
		measurement.PublicationOverlapMS = float64(assemblyEnd.Sub(assemblyStart).Microseconds()) / 1000
	}
	require(t, p.Close())
	require(t, st.Close())
	assertCaptureReleased(t, f.dir)
	members, _ := unpackArchive(t, options.OutputPath, identity)
	texts, binaries, certificates := 0, 0, 0
	for path, data := range members {
		switch {
		case strings.HasSuffix(path, ".rsc"):
			texts++
			if !bytes.Equal(data, originalText) {
				t.Fatal("concurrent publication changed frozen text")
			}
		case strings.HasSuffix(path, ".backup"):
			binaries++
			if !bytes.Equal(data, originalBinary) {
				t.Fatal("concurrent publication changed frozen binary")
			}
		case strings.HasSuffix(path, ".p12"):
			certificates++
		}
	}
	if texts != profile.Devices || (profile.BinaryBytes > 0 && binaries != profile.Devices) || (profile.Certificates && certificates != 2) {
		t.Fatal("archive selection incomplete")
	}
	t.Logf("CAPTURE_MEASUREMENT %s", jsonBytes(t, measurement))
}
