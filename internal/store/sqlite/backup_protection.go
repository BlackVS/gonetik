package sqlite

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/BlackVS/gonetik/internal/retention"
)

// SetBackupProtection checks the displayed identity and commits the flag and
// audit together, serialized against retention and manual deletion.
func (s *Store) SetBackupProtection(ctx context.Context, deviceID, id int64, kind retention.Kind, expected string, protected bool, actor string) error {
	if deviceID <= 0 || id <= 0 || strings.TrimSpace(actor) == "" {
		return fmt.Errorf("invalid backup protection request")
	}
	table := "config_snapshots"
	if kind == retention.Binary {
		table = "binary_backups"
	} else if kind != retention.Text {
		return fmt.Errorf("invalid backup kind")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `UPDATE devices SET id=id WHERE id=?`, deviceID); err != nil {
		return err
	}
	current, err := backupForDeletion(ctx, tx, deviceID, id, kind)
	if err != nil {
		return err
	}
	if current.Identity != expected {
		return ErrBackupChanged
	}
	if _, err = tx.ExecContext(ctx, `UPDATE `+table+` SET protected=? WHERE id=? AND device_id=?`, protected, id, deviceID); err != nil {
		return err
	}
	detail, err := json.Marshal(struct {
		Kind      retention.Kind `json:"kind"`
		ID        int64          `json:"id"`
		Protected bool           `json:"protected"`
	}{kind, id, protected})
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO audit_log(at,actor,action,device_id,detail,mutating) VALUES(?,?,'backup.protection',?,?,1)`, now(), actor, deviceID, string(detail)); err != nil {
		return err
	}
	return tx.Commit()
}
