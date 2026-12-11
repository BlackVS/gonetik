package sqlite

import (
	"context"
	"time"

	"github.com/BlackVS/gonetik/internal/retention"
)

func (s *Store) DeleteDevice(ctx context.Context, id int64) error {
	ctx, release, err := s.AcquireArtifacts(ctx, true)
	if err != nil {
		return err
	}
	defer release()
	return s.deleteDevice(ctx, id)
}

func (s *Store) DeleteBinaryBackup(ctx context.Context, id int64) error {
	ctx, release, err := s.AcquireArtifacts(ctx, true)
	if err != nil {
		return err
	}
	defer release()
	return s.deleteBinaryBackup(ctx, id)
}

func (s *Store) PruneBinaryBackups(ctx context.Context, cutoff time.Time, keepLast int) ([]PrunedBackup, error) {
	ctx, release, err := s.AcquireArtifacts(ctx, true)
	if err != nil {
		return nil, err
	}
	defer release()
	return s.pruneBinaryBackups(ctx, cutoff, keepLast)
}

func (s *Store) PruneCalendarRetention(ctx context.Context, expectedRevision int64) (CalendarPruneResult, error) {
	ctx, release, err := s.AcquireArtifacts(ctx, true)
	if err != nil {
		return CalendarPruneResult{}, err
	}
	defer release()
	return s.pruneCalendarRetention(ctx, expectedRevision)
}

func (s *Store) DeletePrunedBlob(ctx context.Context, id string, remove func(string) error) (bool, error) {
	ctx, release, err := s.AcquireArtifacts(ctx, true)
	if err != nil {
		return false, err
	}
	defer release()
	return s.deletePrunedBlob(ctx, id, remove)
}

func (s *Store) DeleteBackupArtifact(ctx context.Context, deviceID, id int64, kind retention.Kind, expected, actor string) (string, error) {
	ctx, release, err := s.AcquireArtifacts(ctx, true)
	if err != nil {
		return "", err
	}
	defer release()
	return s.deleteBackupArtifact(ctx, deviceID, id, kind, expected, actor)
}
