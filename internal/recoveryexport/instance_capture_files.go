package recoveryexport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"

	modernsqlite "modernc.org/sqlite"
	"modernc.org/sqlite/lib"
)

// Source writers remain fenced by the capture owner while the separate read-only
// connection runs VACUUM. VACUUM cannot run inside the inventory transaction.
func snapshotInstanceDatabase(ctx context.Context, source, target string, maximum int64) error {
	if maximum <= 0 {
		return errors.New("standalone SQLite snapshot has no remaining payload budget")
	}
	if checkPath(source, false) != nil {
		return errors.New("snapshot source is missing or linked")
	}
	f, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return errors.New("snapshot destination must be new")
	}
	if err = f.Close(); err != nil {
		return err
	}
	db, err := sql.Open("sqlite", sqliteURI(source, "mode=ro&_pragma=busy_timeout(5000)&_pragma=cache_size(-2048)"))
	if err != nil {
		return errors.New("cannot open snapshot source read-only")
	}
	defer db.Close()
	connection, err := db.Conn(ctx)
	if err != nil {
		return errors.New("cannot read snapshot source")
	}
	defer connection.Close()
	// This profile bounds individual SQLite values independently of streamed
	// filesystem payloads. Oversized existing records fail capture explicitly.
	if _, err = modernsqlite.Limit(connection, sqlite3.SQLITE_LIMIT_LENGTH, 64<<20); err != nil {
		return errors.New("cannot enforce SQLite value limit")
	}
	var pageSize, pageCount int64
	if err = connection.QueryRowContext(ctx, "PRAGMA page_size").Scan(&pageSize); err != nil || pageSize <= 0 {
		return errors.New("cannot measure SQLite page size")
	}
	if err = connection.QueryRowContext(ctx, "PRAGMA page_count").Scan(&pageCount); err != nil || pageCount <= 0 || pageCount > maximum/pageSize {
		return errors.New("SQLite logical size exceeds the remaining snapshot budget")
	}
	if _, err = connection.ExecContext(ctx, "VACUUM INTO ?", target); err != nil {
		return errors.Join(errors.New("cannot create standalone SQLite snapshot"), ctx.Err())
	}
	info, err := os.Lstat(target)
	if err != nil || !info.Mode().IsRegular() || !instanceSingleLink(info) || info.Size() <= 0 || info.Size() > maximum {
		return errors.New("standalone SQLite snapshot exceeds the payload budget or has an invalid path")
	}
	output, err := sql.Open("sqlite", sqliteURI(target, "mode=ro&immutable=1&_pragma=cache_size(-2048)"))
	if err != nil {
		return errors.New("cannot open standalone SQLite snapshot")
	}
	defer output.Close()
	var integrity string
	if err = output.QueryRowContext(ctx, "PRAGMA integrity_check(1)").Scan(&integrity); err != nil || integrity != "ok" {
		return errors.Join(errors.New("standalone SQLite snapshot failed integrity verification"), ctx.Err())
	}
	file, err := os.OpenFile(target, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	return errors.Join(file.Sync(), file.Close())
}

func copyInstanceCaptureFile(ctx context.Context, entry InstanceInventoryEntry, target string, generated []byte) error {
	var input io.Reader
	var source *os.File
	var before os.FileInfo
	if entry.Method == "generate-effective-config" {
		input = bytes.NewReader(generated)
	} else {
		if checkPath(entry.Source, false) != nil {
			return errors.New("capture source path changed")
		}
		var err error
		source, err = os.Open(entry.Source)
		if err != nil {
			return errors.New("cannot open capture source")
		}
		defer source.Close()
		before, err = source.Stat()
		if err != nil || before.Size() != entry.Bytes || !before.Mode().IsRegular() {
			return errors.New("capture source size changed")
		}
		input = source
	}
	output, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return errors.New("capture payload destination must be new")
	}
	reader := &validationReader{ctx: ctx, r: input, limit: entry.Bytes, digest: sha256.New()}
	_, copyErr := io.CopyBuffer(output, reader, make([]byte, 64<<10))
	syncErr := output.Sync()
	closeErr := output.Close()
	if copyErr != nil || syncErr != nil || closeErr != nil || reader.read != entry.Bytes {
		return errors.Join(errors.New("capture payload copy failed"), ctx.Err())
	}
	if source != nil {
		after, err := source.Stat()
		current, pathErr := os.Lstat(entry.Source)
		if err != nil || pathErr != nil || !os.SameFile(before, current) || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
			return errors.New("capture source changed during copy")
		}
	}
	return nil
}

func hashInstanceCaptureFile(ctx context.Context, path, logical string, maximum int64) (InstanceFile, error) {
	file, err := os.Open(path)
	if err != nil {
		return InstanceFile{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || !instanceSingleLink(info) || info.Size() > maximum {
		return InstanceFile{}, errors.New("invalid staged payload or payload budget exceeded")
	}
	digest := sha256.New()
	reader := &validationReader{ctx: ctx, r: file, limit: maximum, digest: digest}
	if _, err = io.Copy(io.Discard, reader); err != nil || reader.read != info.Size() {
		return InstanceFile{}, errors.Join(errors.New("cannot hash staged payload"), ctx.Err())
	}
	return InstanceFile{Path: logical, Size: reader.read, SHA256: hex.EncodeToString(digest.Sum(nil))}, nil
}

func syncCaptureDirectories(root string, files []InstanceFile) error {
	seen := map[string]bool{}
	for _, file := range files {
		for dir := filepath.Dir(filepath.Join(root, filepath.FromSlash(file.Path))); ; dir = filepath.Dir(dir) {
			if !seen[dir] {
				if err := syncInstanceDirectory(dir); err != nil {
					return err
				}
				seen[dir] = true
			}
			if dir == root {
				break
			}
		}
	}
	return nil
}
