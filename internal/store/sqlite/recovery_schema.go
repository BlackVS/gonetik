package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"strings"
)

// CheckRecoverySchema requires exactly the shipped migration set, without
// applying migrations. The caller supplies its existing read-only transaction.
func CheckRecoverySchema(ctx context.Context, tx *sql.Tx) error {
	names, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		return err
	}
	expected := make(map[string]bool, len(names))
	for _, name := range names {
		expected[strings.TrimSuffix(strings.TrimPrefix(name, "migrations/"), ".sql")] = true
	}
	rows, err := tx.QueryContext(ctx, "SELECT version FROM schema_migrations")
	if err != nil {
		return errors.New("unsupported recovery schema")
	}
	defer rows.Close()
	for rows.Next() {
		var version string
		if err := rows.Scan(&version); err != nil || !expected[version] {
			return errors.New("unsupported recovery schema")
		}
		delete(expected, version)
	}
	if err := rows.Err(); err != nil {
		return errors.New("cannot read recovery schema")
	}
	if len(expected) != 0 {
		return errors.New("unsupported recovery schema")
	}
	return nil
}
