package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"io/fs"
	"strings"
)

// SupportedSchemaRange describes the migration chain shipped in this binary.
func SupportedSchemaRange() (string, string) {
	names, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil || len(names) == 0 {
		panic("missing compiled schema")
	}
	trim := func(s string) string { return strings.TrimSuffix(strings.TrimPrefix(s, "migrations/"), ".sql") }
	return trim(names[0]), trim(names[len(names)-1])
}

// checkKnownSchema runs before any migration or write. Unknown future migration
// names are not compatible just because the database can be opened by SQLite.
func checkKnownSchema(ctx context.Context, db *sql.DB) error {
	var exists int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='table' AND name='schema_migrations'`).Scan(&exists); err != nil {
		return err
	}
	if exists == 0 {
		return nil
	}
	names, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		return err
	}
	known := map[string]bool{}
	for _, n := range names {
		known[strings.TrimSuffix(strings.TrimPrefix(n, "migrations/"), ".sql")] = true
	}
	rows, err := db.QueryContext(ctx, `SELECT version FROM schema_migrations`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return err
		}
		if !known[name] {
			return fmt.Errorf("unsupported database migration %q; use a compatible Gonetik binary", name)
		}
	}
	return rows.Err()
}
