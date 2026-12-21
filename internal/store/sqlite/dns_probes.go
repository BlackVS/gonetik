package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

func (s *Store) DNSProbes(ctx context.Context, id int64) (string, error) {
	var raw string
	err := s.db.QueryRowContext(ctx, `SELECT names FROM dns_probes WHERE device_id=?`, id).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return raw, err
}

// Bind the write to the device shown on the form even if an ID was recycled.
func (s *Store) SaveDNSProbes(ctx context.Context, id int64, instance, actor string, names []string) error {
	if instance == "" || actor == "" {
		return errors.New("missing DNS preference identity")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `INSERT INTO dns_probes(device_id,names)
SELECT id,? FROM devices WHERE id=? AND instance_id=?
ON CONFLICT(device_id) DO UPDATE SET names=excluded.names`, strings.Join(names, "\n"), id, instance)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return errors.New("device changed")
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO audit_log(at,actor,action,device_id,detail,mutating) VALUES(?,?,'dns.probes.saved',?,?,1)`, now(), actor, id, fmt.Sprintf(`{"count":%d}`, len(names))); err != nil {
		return err
	}
	return tx.Commit()
}
