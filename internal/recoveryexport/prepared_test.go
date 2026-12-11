package recoveryexport

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/capturework"
	"github.com/BlackVS/gonetik/internal/certcontainer"
	"github.com/BlackVS/gonetik/internal/snapshot"
	"github.com/BlackVS/gonetik/internal/stateaccess"
)

func fixtureCaptureLimits() captureLimits {
	return captureLimits{
		Payload: DefaultLimits(), Workspace: capturework.Limits{SourceBytes: 8 << 20, OutputBytes: 8 << 20, InstanceBytes: 16 << 20, Entries: 32},
		MetadataBytes: 16 << 20, WALBytes: 16 << 20, CertificateBytes: certcontainer.MaxBytes, ArtifactCount: 32, PreparationTimeout: 10 * time.Second, AssemblyTimeout: 10 * time.Second,
	}
}

func liveFixture(t *testing.T, f fixture) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", strings.Replace(coldURI(filepath.Join(f.dir, "gonetik.db")), "mode=ro&immutable=1", "mode=rw", 1))
	require(t, err)
	t.Cleanup(func() { db.Close() })
	_, err = db.Exec("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0")
	require(t, err)
	return db
}

func assertCaptureReleased(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(dir, ".gonetik-captures-v1"))
	if !os.IsNotExist(err) {
		require(t, err)
		if len(entries) != 0 {
			t.Fatal("capture workspace leaked")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	owner, err := stateaccess.Open(ctx, dir, true)
	require(t, err)
	g, err := owner.Artifacts(ctx, true)
	require(t, err)
	require(t, g.Close())
	g, err = owner.Capture(ctx)
	require(t, err)
	require(t, g.Close())
	require(t, owner.Close())
}

func TestPreparedArchiveSurvivesPublicationAndSourceRemoval(t *testing.T) {
	for _, v2 := range []bool{false, true} {
		t.Run(map[bool]string{false: "v1", true: "mixed-v2"}[v2], func(t *testing.T) {
			f := seedCertificates(t)
			s := Selection{DeviceIDs: []int64{2, 1}, Kinds: []Kind{Plain, Binary}}
			cs := CertificateSelection{Ordinary: &s}
			if v2 {
				cs.OperationIDs = []string{privateOperation, publicOperation}
			}
			identity := archiveIdentity(t)
			original := archiveOptions(t, identity)
			r := open(t, f, DefaultLimits())
			var err error
			if v2 {
				_, err = r.WriteCertificateArchive(context.Background(), cs, certcontainer.MaxBytes, original)
			} else {
				_, err = r.WriteArchive(context.Background(), s, original)
			}
			require(t, err)
			require(t, r.Close())
			db := liveFixture(t, f)
			p, err := prepareSourceAtSnapshot(context.Background(), f.dir, cs, fixtureCaptureLimits(), func(ctx context.Context) error {
				// The snapshot is already established: this committed writer must not
				// change inventory or payload selected by the prepared source.
				_, e := db.ExecContext(ctx, `UPDATE devices SET name='new inventory' WHERE id=1;
				INSERT INTO config_snapshots(device_id,taken_at,canon_sha256,raw_zstd,canon_zstd,os_version,changed,reason,sensitive,checked_at)
				SELECT device_id,'2027-01-01T00:00:00Z',canon_sha256,?,canon_zstd,os_version,changed,reason,sensitive,checked_at FROM config_snapshots WHERE id=?`, snapshot.Compress("new publication"), f.plainID)
				return e
			})
			require(t, err)
			defer p.Close()
			// All metadata and keys are frozen, not aliases of the caller's slices.
			s.DeviceIDs[0] = 999
			if v2 {
				cs.OperationIDs[0] = publicOperation
			}
			owner, err := stateaccess.Open(context.Background(), f.dir, false)
			require(t, err)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			g, err := owner.Artifacts(ctx, true) // Preparation released artifact ownership.
			require(t, err)
			_, err = db.Exec("DELETE FROM config_snapshots; DELETE FROM binary_backups")
			require(t, err)
			require(t, db.Close())
			require(t, os.Remove(filepath.Join(f.dir, "gonetik.db")))
			require(t, os.Remove(filepath.Join(f.dir, "master.key")))
			require(t, os.RemoveAll(filepath.Join(f.dir, "blobs")))
			require(t, g.Close())
			require(t, owner.Close())
			writer := p.archiveWriter()
			output := archiveOptions(t, identity)
			equivalent := Selection{DeviceIDs: []int64{1, 2}, Kinds: []Kind{Binary, Plain}}
			if v2 {
				_, err = writer.writeCertificateArchive(context.Background(), CertificateSelection{Ordinary: &equivalent, OperationIDs: []string{publicOperation, privateOperation}}, certcontainer.MaxBytes, output, defaultArchiveOps())
			} else {
				_, err = writer.writeArchive(context.Background(), equivalent, output, defaultArchiveOps())
			}
			require(t, err)
			first, fo := unpackArchive(t, original.OutputPath, identity)
			second, so := unpackArchive(t, output.OutputPath, identity)
			withoutCreationTime(t, first)
			withoutCreationTime(t, second)
			if !reflect.DeepEqual(first, second) || !reflect.DeepEqual(fo, so) {
				t.Fatal("frozen inventory, payload or password changed")
			}
			require(t, p.Close())
			assertCaptureReleased(t, f.dir)
		})
	}
}

func TestPreparedCaptureBudgetsAndCancellationCleanUp(t *testing.T) {
	base := seed(t)
	for _, mode := range []string{"count", "metadata", "oversized-metadata", "compressed", "source", "entries", "deadline", "cancel", "wal", "wal-growth"} {
		t.Run(mode, func(t *testing.T) {
			f := clone(t, base)
			db := liveFixture(t, f)
			l := fixtureCaptureLimits()
			s := Selection{AllDevices: true, Kinds: []Kind{Plain, Binary}}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var hook func(context.Context) error
			switch mode {
			case "count":
				l.ArtifactCount = 1
			case "metadata":
				l.MetadataBytes = 1
			case "oversized-metadata":
				_, err := db.Exec("UPDATE devices SET name=? WHERE id=1", strings.Repeat("x", 4097))
				require(t, err)
			case "compressed":
				l.Payload.CompressedTextBytes = 1
			case "source":
				l.Workspace.SourceBytes = 1
			case "entries":
				l.Workspace.Entries = 1
			case "deadline":
				l.PreparationTimeout = 50 * time.Millisecond
				hook = func(c context.Context) error { <-c.Done(); return c.Err() }
			case "cancel":
				hook = func(c context.Context) error { cancel(); return c.Err() }
			case "wal":
				_, err := db.Exec("UPDATE devices SET name='wal' WHERE id=1")
				require(t, err)
				l.WALBytes = 1
			case "wal-growth":
				info, err := os.Stat(filepath.Join(f.dir, "gonetik.db-wal"))
				if err == nil {
					l.WALBytes = info.Size() + 4096
				} else if os.IsNotExist(err) {
					l.WALBytes = 4096
				} else {
					t.Fatal(err)
				}
				hook = func(c context.Context) error {
					if _, e := db.Exec("UPDATE config_snapshots SET raw_zstd=?", make([]byte, 64<<10)); e != nil {
						return e
					}
					select {
					case <-c.Done():
						return c.Err()
					case <-time.After(2 * time.Second):
						return errors.New("WAL monitor did not cancel")
					}
				}
			}
			p, err := prepareSourceAtSnapshot(ctx, f.dir, CertificateSelection{Ordinary: &s}, l, hook)
			if err == nil || p != nil {
				if p != nil {
					p.Close()
				}
				t.Fatal("invalid capture succeeded")
			}
			if mode == "cancel" && !errors.Is(err, context.Canceled) {
				t.Fatal("cancellation lost", err)
			}
			if mode == "deadline" && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("deadline lost", err)
			}
			if strings.HasPrefix(mode, "wal") && !strings.Contains(err.Error(), "WAL limit") {
				t.Fatal("WAL cancellation missing", err)
			}
			require(t, db.Close())
			assertCaptureReleased(t, f.dir)
		})
	}
}

func TestPreparedSourceRejectsChangedSelectionAndCorruption(t *testing.T) {
	f := seed(t)
	s := Selection{DeviceIDs: []int64{1}, Kinds: []Kind{Binary, Plain}}
	p, err := prepareSource(context.Background(), f.dir, CertificateSelection{Ordinary: &s}, fixtureCaptureLimits())
	require(t, err)
	defer p.Close()
	calls := 0
	visit := func(Content) error { calls++; return nil }
	_, err = p.Read(context.Background(), Selection{DeviceIDs: []int64{2}, Kinds: s.Kinds}, visit)
	if err == nil || calls != 0 {
		t.Fatal("changed selection reached visitor")
	}
	// Retained ciphertext still goes through size/hash/password validation.
	p.ordinary[0].SHA256 = strings.Repeat("0", 64)
	_, err = p.Read(context.Background(), s, visit)
	if err == nil || calls != 0 {
		t.Fatal("corrupt pinned payload metadata accepted")
	}
	require(t, p.Close())
	if _, err = p.Read(context.Background(), s, visit); err == nil {
		t.Fatal("read after close")
	}
	assertCaptureReleased(t, f.dir)
}
