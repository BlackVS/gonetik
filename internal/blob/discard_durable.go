package blob

import (
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// DiscardReservedDurably removes only this reservation's final and temporary
// files, then checkpoints their directory. The caller must fence writers and
// retain ownership on every error, including when the files are already absent.
func (s *Store) DiscardReservedDurably(id string) error {
	return s.discardReservedDurably(id, checkpointRemovalDirectory)
}

func (s *Store) discardReservedDurably(id string, checkpoint func(string) error) error {
	if len(id) != 32 || strings.ToLower(id) != id {
		return errors.New("invalid reserved blob ID")
	}
	if _, err := hex.DecodeString(id); err != nil {
		return errors.New("invalid reserved blob ID")
	}
	if err := s.ctx.Err(); err != nil {
		return err
	}
	// The root and shard must be real directories. Their ancestors remain
	// trusted, owner-controlled paths, as for all blob operations.
	for _, dir := range []string{s.dir, filepath.Dir(s.path(id))} {
		info, err := os.Lstat(dir)
		if os.IsNotExist(err) && dir != s.dir {
			// No shard was ever written, or its removal still needs a checkpoint.
			return errors.Join(checkpoint(s.dir), s.ctx.Err())
		}
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("reserved blob directory is not a regular directory")
		}
	}
	if err := s.DiscardReserved(id); err != nil {
		return err
	}
	// Retry the checkpoint even if a previous attempt already removed the files.
	return errors.Join(checkpoint(filepath.Dir(s.path(id))), s.ctx.Err())
}
