package sqlite

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
)

func TestS3DestinationSaveRollbackAndAudit(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	seal := func(int64) ([]byte, error) { return []byte("sealed fixture"), nil }
	failed := func(int64) ([]byte, error) { return nil, errors.New("fixture sealing failure") }
	if _, err := s.SaveS3Destination(ctx, 0, 0, "new", "admin", failed); err == nil {
		t.Fatal("failure ignored")
	}
	rows, total, err := s.S3Destinations(ctx, 25, 0)
	if err != nil || total != 0 || len(rows) != 0 {
		t.Fatal("partial insert")
	}
	id, err := s.SaveS3Destination(ctx, 0, 0, "original", "admin", seal)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.SaveS3Destination(ctx, id, 1, "uncommitted", "admin", failed); err == nil {
		t.Fatal("failure ignored")
	}
	row, err := s.S3Destination(ctx, id)
	if err != nil || row.Revision != 1 || row.Name != "original" {
		t.Fatal("partial update", err)
	}
	var audits int
	if err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE action='s3_destination.saved'`).Scan(&audits); err != nil || audits != 1 {
		t.Fatal("audit not transactional", audits, err)
	}
	if err = s.DeleteS3Destination(ctx, id, 1, "admin"); err != nil {
		t.Fatal(err)
	}
	if err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE action='s3_destination.deleted'`).Scan(&audits); err != nil || audits != 1 {
		t.Fatal("delete audit", err)
	}
}

func TestS3DestinationReferencedDefinitionBlocksDeletion(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	id, err := s.SaveS3Destination(ctx, 0, 0, "copies", "admin", func(int64) ([]byte, error) { return []byte("sealed"), nil })
	if err != nil {
		t.Fatal(err)
	}
	for _, enabled := range []bool{false, true} {
		def, err := s.CreateJobDef(ctx, domain.JobDefinition{Name: fmt.Sprint("copy-", enabled), Kind: domain.JobExternalCopy, CronExpr: "CRON_TZ=UTC 0 0 * * 0", Enabled: enabled, Params: map[string]string{"destination_id": fmt.Sprint(id)}})
		if err != nil {
			t.Fatal(err)
		}
		err = s.DeleteS3Destination(ctx, id, 1, "admin")
		var referenced *S3DestinationReferencedError
		if !errors.As(err, &referenced) || referenced.DefinitionID != def {
			t.Fatalf("expected referencing definition, got %v", err)
		}
		if _, err = s.S3Destination(ctx, id); err != nil {
			t.Fatal(err)
		}
		if _, err = s.db.ExecContext(ctx, `DELETE FROM job_definitions WHERE id=?`, def); err != nil {
			t.Fatal(err)
		}
	}
	var audits int
	if err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE action='s3_destination.deleted'`).Scan(&audits); err != nil || audits != 0 {
		t.Fatal(audits, err)
	}
	if err = s.DeleteS3Destination(ctx, id, 1, "admin"); err != nil {
		t.Fatal(err)
	}
}
