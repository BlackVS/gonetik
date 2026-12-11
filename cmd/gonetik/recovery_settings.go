package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/BlackVS/gonetik/internal/config"
	"github.com/BlackVS/gonetik/internal/jobs"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/stateaccess"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// Read the database and master key under shared rotation ownership, without
// creating state or running service migrations. All queries share one snapshot.
func readRecoveryState(ctx context.Context, path string, read func(*sql.Tx, *secret.Box) error) error {
	fail := func() error { return errors.New("cannot read existing recovery state") }
	cfg, err := config.LoadForBackupAlertStatus(path)
	if err != nil {
		return fail()
	}
	for _, p := range []string{cfg.DBPath(), cfg.MasterKeyPath()} {
		info, e := os.Stat(p)
		if e != nil || !info.Mode().IsRegular() {
			return fail()
		}
	}
	owner, err := stateaccess.Open(ctx, cfg.DataDir, false)
	if err != nil {
		return fail()
	}
	defer owner.Close()
	f, err := os.Open(cfg.MasterKeyPath())
	if err != nil {
		return fail()
	}
	key, err := io.ReadAll(io.LimitReader(f, 33))
	defer clear(key)
	f.Close()
	if err != nil || len(key) != 32 {
		return fail()
	}
	box, err := secret.New(key)
	if err != nil {
		return fail()
	}
	abs, err := filepath.Abs(cfg.DBPath())
	if err != nil {
		return fail()
	}
	p := filepath.ToSlash(abs)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	u := url.URL{Scheme: "file", Path: p, RawQuery: "mode=ro&_pragma=busy_timeout(5000)"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return fail()
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return fail()
	}
	defer tx.Rollback()
	return read(tx, box)
}

func readRecoverySettings(ctx context.Context, tx *sql.Tx, box *secret.Box, id int64) (jobs.S3DestinationSettings, error) {
	var settings jobs.S3DestinationSettings
	var sealed []byte
	if err := tx.QueryRowContext(ctx, "SELECT sealed FROM s3_destinations WHERE id=? AND length(sealed)<=65536", id).Scan(&sealed); err != nil {
		return settings, err
	}
	plain, err := box.Open(sealed, jobs.S3DestinationAAD(id))
	defer clear(plain)
	if err != nil || json.Unmarshal(plain, &settings) != nil {
		return jobs.S3DestinationSettings{}, errors.New("cannot read saved recovery settings")
	}
	return settings, nil
}
