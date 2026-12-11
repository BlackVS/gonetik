package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"strings"
)

var ErrS3DestinationConflict = errors.New("S3 destination changed; reload before continuing")

type S3DestinationRow struct {
	ID, Revision int64
	Name         string
	Sealed       []byte
}

func (s *Store) S3Destination(ctx context.Context, id int64) (d S3DestinationRow, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT id,name,revision,sealed FROM s3_destinations WHERE id=?`, id).Scan(&d.ID, &d.Name, &d.Revision, &d.Sealed)
	return
}

func (s *Store) S3DestinationMetadata(ctx context.Context, id int64) (d S3DestinationRow, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT id,name,revision FROM s3_destinations WHERE id=?`, id).Scan(&d.ID, &d.Name, &d.Revision)
	return
}

func (s *Store) S3Destinations(ctx context.Context, limit, offset int) ([]S3DestinationRow, int, error) {
	if limit < 1 || limit > 100 || offset < 0 {
		return nil, 0, errors.New("invalid destination page")
	}
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM s3_destinations`).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,name,revision FROM s3_destinations ORDER BY id LIMIT ? OFFSET ?`, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []S3DestinationRow{}
	for rows.Next() {
		var d S3DestinationRow
		if err = rows.Scan(&d.ID, &d.Name, &d.Revision); err != nil {
			return nil, 0, err
		}
		out = append(out, d)
	}
	return out, total, rows.Err()
}

// Seal runs inside the transaction and must not call the store.
func (s *Store) SaveS3Destination(ctx context.Context, id, revision int64, name, actor string, seal func(int64) ([]byte, error)) (int64, error) {
	if id < 0 || revision < 0 || revision == math.MaxInt64 || strings.TrimSpace(name) == "" || len(name) > 100 || actor == "" || seal == nil || (id == 0 && revision != 0) {
		return 0, errors.New("invalid S3 destination")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if id == 0 {
		result, e := tx.ExecContext(ctx, `INSERT INTO s3_destinations(name,revision,sealed) VALUES(?,1,X'')`, name)
		if e != nil {
			return 0, e
		}
		id, err = result.LastInsertId()
		if err != nil {
			return 0, err
		}
	} else {
		result, e := tx.ExecContext(ctx, `UPDATE s3_destinations SET name=?,revision=revision+1 WHERE id=? AND revision=?`, name, id, revision)
		if e != nil {
			return 0, e
		}
		n, e := result.RowsAffected()
		if e != nil {
			return 0, e
		}
		if n != 1 {
			return 0, ErrS3DestinationConflict
		}
	}
	sealed, err := seal(id)
	if err != nil {
		return 0, err
	}
	if len(sealed) == 0 {
		return 0, errors.New("empty destination ciphertext")
	}
	if _, err = tx.ExecContext(ctx, `UPDATE s3_destinations SET sealed=? WHERE id=?`, sealed, id); err != nil {
		return 0, err
	}
	// An edited destination must be measured again. Preserve opt-in but fence
	// old checks and clear observations made with the previous settings.
	if _, err = tx.ExecContext(ctx, `UPDATE s3_monitoring SET generation=generation+1,next_at=0,lease_token='',lease_until=0,latest=NULL,last_success=NULL,attempts=0,certificate_expires=0 WHERE destination_id=?`, id); err != nil {
		return 0, err
	}
	if err = resetS3Incidents(ctx, tx, id); err != nil {
		return 0, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO audit_log(at,actor,action,detail,mutating) VALUES(?,?,'s3_destination.saved',?,1)`, now(), actor, fmt.Sprintf("destination=%d revision=%d", id, revision+1)); err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

type S3DestinationReferencedError struct {
	DefinitionID int64
}

func (e *S3DestinationReferencedError) Error() string {
	return fmt.Sprintf("Destination is used by external-copy definition #%d. Change or remove that definition before deleting the destination.", e.DefinitionID)
}

func (s *Store) DeleteS3Destination(ctx context.Context, id, revision int64, actor string) error {
	if actor == "" {
		return errors.New("actor is required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Acquire the writer lock before reading references; creation checks existence atomically.
	if _, err = tx.ExecContext(ctx, `UPDATE s3_destinations SET revision=revision WHERE id=?`, id); err != nil {
		return err
	}
	var definitionID int64
	err = tx.QueryRowContext(ctx, `SELECT id FROM job_definitions WHERE kind='external_copy' AND CAST(json_extract(params,'$.destination_id') AS INTEGER)=? ORDER BY id LIMIT 1`, id).Scan(&definitionID)
	if err == nil {
		return &S3DestinationReferencedError{DefinitionID: definitionID}
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	result, err := tx.ExecContext(ctx, `DELETE FROM s3_destinations WHERE id=? AND revision=?`, id, revision)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrS3DestinationConflict
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO audit_log(at,actor,action,detail,mutating) VALUES(?,?,'s3_destination.deleted',?,1)`, now(), actor, fmt.Sprintf("destination=%d", id)); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ResealS3Destination(ctx context.Context, id int64, previous, next []byte) error {
	result, err := s.db.ExecContext(ctx, `UPDATE s3_destinations SET sealed=? WHERE id=? AND sealed=?`, next, id, previous)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n != 1 {
		return ErrS3DestinationConflict
	}
	return err
}
