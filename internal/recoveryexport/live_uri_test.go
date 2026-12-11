package recoveryexport

import (
	"bytes"
	"context"
	"database/sql"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/BlackVS/gonetik/internal/snapshot"
)

func TestLiveURIReadOnlyConnection(t *testing.T) {
	f := seed(t) // Includes spaces, # and % in the source path.
	path := filepath.Join(f.dir, "gonetik.db")
	u, err := url.Parse(liveURI(path))
	require(t, err)
	if u.Query().Get("mode") != "ro" || u.Query().Has("immutable") {
		t.Fatal("live connection must be read-only and participate in WAL")
	}
	db, err := sql.Open("sqlite", u.String())
	require(t, err)
	defer db.Close()
	var queryOnly, busyTimeout int
	require(t, db.QueryRow("PRAGMA query_only").Scan(&queryOnly))
	require(t, db.QueryRow("PRAGMA busy_timeout").Scan(&busyTimeout))
	if queryOnly != 1 || busyTimeout != 250 {
		t.Fatal("live connection pragmas were not applied")
	}
	if _, err = db.Exec("UPDATE devices SET name='forbidden' WHERE id=1"); err == nil {
		t.Fatal("live recovery connection permitted a write")
	}
	var name string
	require(t, db.QueryRow("SELECT name FROM devices WHERE id=1").Scan(&name))
	if name != "router-one" {
		t.Fatal("inventory changed")
	}
}

func TestPreparedSourceReadsCommittedWAL(t *testing.T) {
	f := seed(t)
	db := liveFixture(t, f)
	path := filepath.Join(f.dir, "gonetik.db")
	before, err := os.ReadFile(path)
	require(t, err)
	const body = "/system identity set name=wal-only\n"
	res, err := db.Exec(`INSERT INTO config_snapshots(device_id,taken_at,canon_sha256,raw_zstd,canon_zstd,os_version,changed,reason,sensitive,checked_at)
	 SELECT device_id,'2027-01-01T00:00:00Z',canon_sha256,?,canon_zstd,os_version,changed,reason,sensitive,checked_at FROM config_snapshots WHERE id=?`, snapshot.Compress(body), f.plainID)
	require(t, err)
	id, err := res.LastInsertId()
	require(t, err)
	after, err := os.ReadFile(path)
	require(t, err)
	wal, err := os.Stat(path + "-wal")
	require(t, err)
	if !bytes.Equal(before, after) || wal.Size() <= 32 {
		t.Fatal("fixture must keep the new committed row only in the WAL")
	}
	if r, err := OpenColdCopy(f.dir, DefaultLimits()); err == nil {
		r.Close()
		t.Fatal("cold reader accepted live sidecars")
	}
	s := Selection{DeviceIDs: []int64{1}, Kinds: []Kind{Plain}}
	p, err := prepareSource(context.Background(), f.dir, CertificateSelection{Ordinary: &s}, fixtureCaptureLimits())
	require(t, err)
	defer p.Close()
	visits := 0
	_, err = p.Read(context.Background(), s, func(c Content) error {
		visits++
		if c.ID != id || string(c.Data) != body {
			t.Fatal("prepared source missed the committed WAL-only row")
		}
		return nil
	})
	require(t, err)
	if visits != 1 {
		t.Fatal("missing artifact")
	}
	require(t, p.Close())
	require(t, db.Close())
	assertCaptureReleased(t, f.dir)
}
