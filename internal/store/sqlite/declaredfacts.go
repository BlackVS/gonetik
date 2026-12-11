package sqlite

import (
	"context"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

// SetDeclaredFact stores or replaces a declared fact. One declaration per
// (scope, subject, kind, key): re-declaring the same thing updates the reason,
// author, timestamp and expiry rather than accumulating duplicates.
func (s *Store) SetDeclaredFact(ctx context.Context, f domain.DeclaredFact) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO declared_facts (scope, subject, kind, key, value, reason, declared_by, declared_at, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT (scope, subject, kind, key) DO UPDATE SET
		   value = excluded.value, reason = excluded.reason,
		   declared_by = excluded.declared_by, declared_at = excluded.declared_at,
		   expires_at = excluded.expires_at`,
		f.Scope, f.Subject, f.Kind, f.Key, f.Value, f.Reason, f.DeclaredBy,
		now(), rfc3339OrEmpty(f.ExpiresAt))
	return err
}

const factCols = `id, scope, subject, kind, key, value, reason, declared_by, declared_at, expires_at`

func scanFact(row interface{ Scan(...any) error }) (domain.DeclaredFact, error) {
	var f domain.DeclaredFact
	var declaredAt, expiresAt string
	err := row.Scan(&f.ID, &f.Scope, &f.Subject, &f.Kind, &f.Key, &f.Value,
		&f.Reason, &f.DeclaredBy, &declaredAt, &expiresAt)
	if err != nil {
		return f, err
	}
	f.DeclaredAt, _ = time.Parse(time.RFC3339, declaredAt)
	if expiresAt != "" {
		f.ExpiresAt, _ = time.Parse(time.RFC3339, expiresAt)
	}
	return f, nil
}

// ListDeclaredFacts returns declared facts, newest first. A non-empty scope
// and/or subject narrows the list; both empty returns everything.
func (s *Store) ListDeclaredFacts(ctx context.Context, scope domain.FactScope, subject string) ([]domain.DeclaredFact, error) {
	q := `SELECT ` + factCols + ` FROM declared_facts`
	var args []any
	var where string
	if scope != "" {
		where += ` scope = ?`
		args = append(args, scope)
	}
	if subject != "" {
		if where != "" {
			where += ` AND`
		}
		where += ` subject = ?`
		args = append(args, subject)
	}
	if where != "" {
		q += ` WHERE` + where
	}
	q += ` ORDER BY declared_at DESC, id DESC`

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.DeclaredFact
	for rows.Next() {
		f, err := scanFact(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// DeleteDeclaredFact removes the declaration identified by
// (scope, subject, kind, key). ok=false means there was nothing to remove.
func (s *Store) DeleteDeclaredFact(ctx context.Context, scope domain.FactScope, subject, kind, key string) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM declared_facts WHERE scope = ? AND subject = ? AND kind = ? AND key = ?`,
		scope, subject, kind, key)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ActiveAuditAcks returns the rule ids a device's operator has accepted, mapped
// to the declaration behind each — expired acks excluded, so an acceptance with
// a deadline stops muting the finding once it lapses. The audit consults this
// to move accepted findings out of the active set.
func (s *Store) ActiveAuditAcks(ctx context.Context, deviceName string) (map[string]domain.DeclaredFact, error) {
	facts, err := s.ListDeclaredFacts(ctx, domain.FactDevice, deviceName)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	out := map[string]domain.DeclaredFact{}
	for _, f := range facts {
		if f.Kind == domain.KindAuditAck && f.Active(now) {
			out[f.Key] = f
		}
	}
	return out, nil
}

func rfc3339OrEmpty(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
