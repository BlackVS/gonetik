package sqlite

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// OpenForMaintenance excludes all ordinary owners and refuses interrupted key
// rotation. Like ordinary Open it honors the recovery gate before migrations.
func OpenForMaintenance(ctx context.Context, path string) (*Store, error) {
	s, err := openOwned(ctx, path, true)
	if err != nil {
		return nil, err
	}
	if _, err = os.Lstat(filepath.Join(s.dataDir, "master.key.rotating")); !os.IsNotExist(err) {
		s.Close()
		return nil, errors.New("unfinished or unreadable key rotation; resume key rotate first")
	}
	return s, nil
}

// MaintenanceHold suspends automatic retention and failed-copy cleanup only.
// Schedules, notifications, monitoring and explicit operator actions are separate.
type MaintenanceHold struct {
	Held      bool   `json:"held"`
	UpdatedAt string `json:"updated_at"`
	UpdatedBy string `json:"updated_by"`
}

func (s *Store) GetMaintenanceHold(ctx context.Context) (MaintenanceHold, error) {
	var h MaintenanceHold
	var held int
	err := s.db.QueryRowContext(ctx, `SELECT held, updated_at, updated_by FROM maintenance_hold WHERE id=1`).Scan(&held, &h.UpdatedAt, &h.UpdatedBy)
	if err != nil {
		return h, err
	}
	if held != 0 && held != 1 || strings.TrimSpace(h.UpdatedBy) == "" {
		return h, errors.New("invalid maintenance hold")
	}
	if _, err = time.Parse(time.RFC3339, h.UpdatedAt); err != nil {
		return h, errors.New("invalid maintenance hold timestamp")
	}
	h.Held = held == 1
	return h, nil
}

// SetMaintenanceHold requires exclusive state ownership. This excludes active
// engines for the entire change, including any already-running cleanup pass.
// Recovery normalization will set the same row in its own offline transaction.
func (s *Store) SetMaintenanceHold(ctx context.Context, held bool, actor string) error {
	if !s.owner.Exclusive() {
		return errors.New("maintenance changes require exclusive state ownership; stop the service first")
	}
	if strings.TrimSpace(actor) == "" {
		return errors.New("maintenance actor is required")
	}
	current, err := s.GetMaintenanceHold(ctx)
	if err != nil {
		return err
	}
	if current.Held == held {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	at := now()
	if _, err = tx.ExecContext(ctx, `UPDATE maintenance_hold SET held=?, updated_at=?, updated_by=? WHERE id=1`, held, at, actor); err != nil {
		return err
	}
	detail, err := json.Marshal(MaintenanceHold{Held: held, UpdatedAt: at, UpdatedBy: actor})
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO audit_log (at,actor,action,detail,mutating) VALUES (?,?,'maintenance.changed',?,1)`, at, actor, string(detail)); err != nil {
		return err
	}
	return tx.Commit()
}
