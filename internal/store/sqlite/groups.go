package sqlite

import (
	"context"
	"database/sql"
	"errors"
)

// DeviceGroup is a named set of devices; canary groups seed campaign wave 0.
type DeviceGroup struct {
	ID       int64
	Name     string
	IsCanary bool
	Members  int
	Kind     string
}

func (s *Store) GroupName(ctx context.Context, id int64) (string, error) {
	var name string
	err := s.db.QueryRowContext(ctx, `SELECT name FROM device_groups WHERE id = ?`, id).Scan(&name)
	return name, err
}

// Automatic reports whether membership is derived rather than editable.
func (g DeviceGroup) Automatic() bool { return g.Kind == "ungrouped" }

// CreateGroup inserts a device group and returns its id.
func (s *Store) CreateGroup(ctx context.Context, name string, isCanary bool) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO device_groups (name, is_canary) VALUES (?, ?)`, name, isCanary)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

var ErrAutomaticGroup = errors.New("automatic group membership and identity cannot be edited or used as a canary")

// RequireExplicitGroup validates write and canary inputs. Missing IDs retain the
// existing foreign-key/no-op behavior of their caller.
func (s *Store) RequireExplicitGroup(ctx context.Context, id int64) error {
	var kind string
	err := s.db.QueryRowContext(ctx, `SELECT kind FROM device_groups WHERE id = ?`, id).Scan(&kind)
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil {
		return err
	}
	if kind == "ungrouped" {
		return ErrAutomaticGroup
	}
	return nil
}

// ListExplicitGroups returns only groups that can be assigned manually.
func (s *Store) ListExplicitGroups(ctx context.Context) ([]DeviceGroup, error) {
	groups, err := s.ListGroups(ctx)
	if err != nil {
		return nil, err
	}
	out := groups[:0]
	for _, g := range groups {
		if !g.Automatic() {
			out = append(out, g)
		}
	}
	return out, nil
}

var ErrGroupNotEmpty = errors.New("remove all members before deleting the group")

// DeleteGroup removes an empty group. Campaigns that
// referenced it as their canary group keep their already-expanded device
// waves — canary_group_id is a planning-time input only — so those
// references are detached (set NULL) in the same transaction; the FK has no
// ON DELETE clause and would otherwise block the delete for any group ever
// used by a campaign.
func (s *Store) DeleteGroup(ctx context.Context, id int64) error {
	if err := s.RequireExplicitGroup(ctx, id); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var members int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM device_group_members WHERE group_id = ?`, id).Scan(&members); err != nil {
		return err
	}
	if members != 0 {
		return ErrGroupNotEmpty
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE update_campaigns SET canary_group_id = NULL WHERE canary_group_id = ?`, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM device_groups WHERE id = ?`, id); err != nil {
		return err
	}
	return tx.Commit()
}

// ListGroups returns all groups with member counts, ordered by name.
func (s *Store) ListGroups(ctx context.Context) ([]DeviceGroup, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT g.id, g.name, g.is_canary, g.kind, COUNT(m.device_id)
		 FROM device_groups g
		 LEFT JOIN effective_group_members m ON m.group_id = g.id
		 GROUP BY g.id ORDER BY g.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DeviceGroup
	for rows.Next() {
		var g DeviceGroup
		if err := rows.Scan(&g.ID, &g.Name, &g.IsCanary, &g.Kind, &g.Members); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// AddGroupMember adds a device to a group (idempotent).
func (s *Store) AddGroupMember(ctx context.Context, groupID, deviceID int64) error {
	if err := s.RequireExplicitGroup(ctx, groupID); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT OR IGNORE INTO device_group_members (group_id, device_id) VALUES (?, ?)`,
		groupID, deviceID)
	return err
}

// RemoveGroupMember removes a device from a group. removed=false means the
// device wasn't a member — the caller decides whether that matters.
func (s *Store) RemoveGroupMember(ctx context.Context, groupID, deviceID int64) (bool, error) {
	if err := s.RequireExplicitGroup(ctx, groupID); err != nil {
		return false, err
	}
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM device_group_members WHERE group_id = ? AND device_id = ?`,
		groupID, deviceID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}
