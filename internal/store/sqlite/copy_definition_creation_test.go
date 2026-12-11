package sqlite

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
)

func TestCopyDefinitionCreationRequiresExistingDestination(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	destination, err := s.SaveS3Destination(ctx, 0, 0, "destination", "admin", func(int64) ([]byte, error) { return []byte("sealed"), nil })
	if err != nil {
		t.Fatal(err)
	}
	def := domain.JobDefinition{Name: "copy", Kind: domain.JobExternalCopy, Params: map[string]string{"destination_id": fmt.Sprint(destination)}}
	// Model the destination disappearing after handler validation, before insertion.
	if _, err = s.S3Destination(ctx, destination); err != nil {
		t.Fatal(err)
	}
	if err = s.DeleteS3Destination(ctx, destination, 1, "admin"); err != nil {
		t.Fatal(err)
	}
	if id, err := s.CreateJobDef(ctx, def); !errors.Is(err, ErrS3DestinationConflict) || id != 0 {
		t.Fatalf("dangling definition: id=%d err=%v", id, err)
	}
	if _, n, err := s.ExternalCopyDefinitions(ctx, 25, 0); err != nil || n != 0 {
		t.Fatal(n, err)
	}
	// Ordinary jobs do not depend on S3 settings.
	if _, err = s.CreateJobDef(ctx, domain.JobDefinition{Name: "ordinary", Kind: domain.JobFacts}); err != nil {
		t.Fatal(err)
	}
}
