package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"

	"github.com/BlackVS/gonetik/internal/config"
)

var ErrInstanceURLConflict = errors.New("instance URL changed; reload before saving")

type InstanceURL struct {
	Revision  int64  `json:"revision"`
	PublicURL string `json:"public_url"`
}

func (s *Store) GetInstanceURL(ctx context.Context) (InstanceURL, error) {
	var value InstanceURL
	err := s.db.QueryRowContext(ctx, `SELECT revision, public_url FROM instance_url WHERE id=1`).Scan(&value.Revision, &value.PublicURL)
	if errors.Is(err, sql.ErrNoRows) {
		return value, nil
	}
	return value, err
}

// SaveInstanceURL records next-start identity without changing a running server.
func (s *Store) SaveInstanceURL(ctx context.Context, publicURL string, revision int64, actor string) error {
	if revision < 0 || revision == math.MaxInt64 || strings.TrimSpace(actor) == "" {
		return fmt.Errorf("invalid revision or actor")
	}
	normalized, err := config.NormalizeInstanceURL(publicURL)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE instance_url SET revision=revision WHERE id=1`); err != nil {
		return err
	}
	var current int64
	err = tx.QueryRowContext(ctx, `SELECT revision FROM instance_url WHERE id=1`).Scan(&current)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if current != revision {
		return ErrInstanceURLConflict
	}
	at := now()
	_, err = tx.ExecContext(ctx, `INSERT INTO instance_url(id,revision,public_url,updated_at,updated_by) VALUES(1,?,?,?,?)
ON CONFLICT(id) DO UPDATE SET revision=excluded.revision,public_url=excluded.public_url,updated_at=excluded.updated_at,updated_by=excluded.updated_by`, revision+1, normalized, at, actor)
	if err != nil {
		return err
	}
	detail, err := json.Marshal(InstanceURL{Revision: revision + 1, PublicURL: normalized})
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit_log(at,actor,action,detail,mutating) VALUES(?,?,'instance.url_saved',?,1)`, at, actor, string(detail)); err != nil {
		return err
	}
	return tx.Commit()
}
