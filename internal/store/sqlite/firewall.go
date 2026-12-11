package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
)

// The firewall policy's write model is a transactional replace-all: the
// authoring format is one YAML document, validated and compiled before it
// gets here, so the store never has to defend referential integrity between
// the fw_* tables — Import already did. The two granular mutators below
// (group members, zone bindings) exist because membership changes are the
// daily operation and must not require round-tripping the whole document.

// ReplaceFWPolicy replaces the entire stored policy in one transaction.
func (s *Store) ReplaceFWPolicy(ctx context.Context, p domain.FWPolicy) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	for _, t := range []string{
		"fw_zones", "fw_zone_bindings", "fw_groups", "fw_group_members",
		"fw_services", "fw_guardrails", "fw_grants", "fw_pair_rules",
		"fw_pair_defaults", "fw_publishes", "fw_tests", "fw_settings",
	} {
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+t); err != nil {
			return fmt.Errorf("clear %s: %w", t, err)
		}
	}

	for _, z := range p.Zones {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO fw_zones (name, role, intra_zone, comment) VALUES (?, ?, ?, ?)`,
			z.Name, string(z.Role), z.IntraZone, z.Comment); err != nil {
			return fmt.Errorf("zone %s: %w", z.Name, err)
		}
	}
	for _, b := range p.Bindings {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO fw_zone_bindings (zone, device, kind, value) VALUES (?, ?, ?, ?)`,
			b.Zone, b.Device, b.Kind, b.Value); err != nil {
			return fmt.Errorf("binding %s/%s %s=%s: %w", b.Zone, b.Device, b.Kind, b.Value, err)
		}
	}
	for _, g := range p.Groups {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO fw_groups (name, comment) VALUES (?, ?)`, g.Name, g.Comment); err != nil {
			return fmt.Errorf("group %s: %w", g.Name, err)
		}
	}
	for _, m := range p.Members {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO fw_group_members (grp, address, comment, expires_at) VALUES (?, ?, ?, ?)`,
			m.Group, m.Address, m.Comment, rfc3339OrEmpty(m.ExpiresAt)); err != nil {
			return fmt.Errorf("member %s in %s: %w", m.Address, m.Group, err)
		}
	}
	for _, sv := range p.Services {
		ports, err := json.Marshal(sv.Ports)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO fw_services (name, ports) VALUES (?, ?)`, sv.Name, string(ports)); err != nil {
			return fmt.Errorf("service %s: %w", sv.Name, err)
		}
	}
	for _, g := range p.Guardrails {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO fw_guardrails (src_kind, src_name, dst_kind, dst_name, service, why)
			 VALUES (?, ?, ?, ?, ?, ?)`,
			string(g.Src.Kind), g.Src.Name, string(g.Dst.Kind), g.Dst.Name, g.Service, g.Why); err != nil {
			return fmt.Errorf("guardrail: %w", err)
		}
	}
	for _, g := range p.Grants {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO fw_grants (grp, dst_kind, dst_name, service, why) VALUES (?, ?, ?, ?, ?)`,
			g.Group, string(g.Dst.Kind), g.Dst.Name, g.Service, g.Why); err != nil {
			return fmt.Errorf("grant for %s: %w", g.Group, err)
		}
	}
	for _, r := range p.PairRules {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO fw_pair_rules (from_zone, to_zone, position, action, src_group, dst_group, src_addr, dst_addr, service, why)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			r.FromZone, r.ToZone, r.Position, r.Action, r.SrcGroup, r.DstGroup,
			r.SrcAddr, r.DstAddr, r.Service, r.Why); err != nil {
			return fmt.Errorf("pair rule %s->%s: %w", r.FromZone, r.ToZone, err)
		}
	}
	for _, d := range p.PairDefaults {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO fw_pair_defaults (from_zone, to_zone, action) VALUES (?, ?, ?)`,
			d.FromZone, d.ToZone, d.Action); err != nil {
			return fmt.Errorf("pair default %s->%s: %w", d.FromZone, d.ToZone, err)
		}
	}
	for _, pub := range p.Publishes {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO fw_publishes (name, device, from_zone, to_addr, service, why)
			 VALUES (?, ?, ?, ?, ?, ?)`,
			pub.Name, pub.Device, pub.FromZone, pub.ToAddr, pub.Service, pub.Why); err != nil {
			return fmt.Errorf("publish %s: %w", pub.Name, err)
		}
	}
	for _, t := range p.Tests {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO fw_tests (name, from_zone, from_group, from_addr, from_device, to_zone, to_group, to_addr, to_device, service, expect)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			t.Name, t.From.Zone, t.From.Group, t.From.Address, t.From.Device,
			t.To.Zone, t.To.Group, t.To.Address, t.To.Device, t.Service, t.Expect); err != nil {
			return fmt.Errorf("test %s: %w", t.Name, err)
		}
	}
	if len(p.MgmtSources) > 0 {
		v, err := json.Marshal(p.MgmtSources)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO fw_settings (key, value) VALUES ('mgmt_sources', ?)`, string(v)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// LoadFWPolicy reads the whole stored policy. An empty store yields an empty
// policy, not an error.
func (s *Store) LoadFWPolicy(ctx context.Context) (domain.FWPolicy, error) {
	var p domain.FWPolicy

	err := s.queryAll(ctx, `SELECT name, role, intra_zone, comment FROM fw_zones ORDER BY name`,
		func(rows *sql.Rows) error {
			var z domain.FWZone
			var role string
			if err := rows.Scan(&z.Name, &role, &z.IntraZone, &z.Comment); err != nil {
				return err
			}
			z.Role = domain.FWZoneRole(role)
			p.Zones = append(p.Zones, z)
			return nil
		})
	if err != nil {
		return p, err
	}
	err = s.queryAll(ctx, `SELECT zone, device, kind, value FROM fw_zone_bindings ORDER BY device, zone, kind, value`,
		func(rows *sql.Rows) error {
			var b domain.FWZoneBinding
			if err := rows.Scan(&b.Zone, &b.Device, &b.Kind, &b.Value); err != nil {
				return err
			}
			p.Bindings = append(p.Bindings, b)
			return nil
		})
	if err != nil {
		return p, err
	}
	err = s.queryAll(ctx, `SELECT name, comment FROM fw_groups ORDER BY name`,
		func(rows *sql.Rows) error {
			var g domain.FWGroup
			if err := rows.Scan(&g.Name, &g.Comment); err != nil {
				return err
			}
			p.Groups = append(p.Groups, g)
			return nil
		})
	if err != nil {
		return p, err
	}
	err = s.queryAll(ctx, `SELECT grp, address, comment, expires_at FROM fw_group_members ORDER BY grp, address`,
		func(rows *sql.Rows) error {
			var m domain.FWGroupMember
			var exp string
			if err := rows.Scan(&m.Group, &m.Address, &m.Comment, &exp); err != nil {
				return err
			}
			if exp != "" {
				// A member whose expiry cannot be read must not silently
				// become permanent.
				t, err := time.Parse(time.RFC3339, exp)
				if err != nil {
					return fmt.Errorf("member %s in %s: expires_at %q: %w", m.Address, m.Group, exp, err)
				}
				m.ExpiresAt = t
			}
			p.Members = append(p.Members, m)
			return nil
		})
	if err != nil {
		return p, err
	}
	err = s.queryAll(ctx, `SELECT name, ports FROM fw_services ORDER BY name`,
		func(rows *sql.Rows) error {
			var sv domain.FWService
			var ports string
			if err := rows.Scan(&sv.Name, &ports); err != nil {
				return err
			}
			if err := json.Unmarshal([]byte(ports), &sv.Ports); err != nil {
				return fmt.Errorf("service %s ports: %w", sv.Name, err)
			}
			p.Services = append(p.Services, sv)
			return nil
		})
	if err != nil {
		return p, err
	}
	err = s.queryAll(ctx, `SELECT src_kind, src_name, dst_kind, dst_name, service, why FROM fw_guardrails ORDER BY id`,
		func(rows *sql.Rows) error {
			var g domain.FWGuardrail
			var sk, dk string
			if err := rows.Scan(&sk, &g.Src.Name, &dk, &g.Dst.Name, &g.Service, &g.Why); err != nil {
				return err
			}
			g.Src.Kind, g.Dst.Kind = domain.FWEndpointKind(sk), domain.FWEndpointKind(dk)
			p.Guardrails = append(p.Guardrails, g)
			return nil
		})
	if err != nil {
		return p, err
	}
	err = s.queryAll(ctx, `SELECT grp, dst_kind, dst_name, service, why FROM fw_grants ORDER BY id`,
		func(rows *sql.Rows) error {
			var g domain.FWGrant
			var dk string
			if err := rows.Scan(&g.Group, &dk, &g.Dst.Name, &g.Service, &g.Why); err != nil {
				return err
			}
			g.Dst.Kind = domain.FWEndpointKind(dk)
			p.Grants = append(p.Grants, g)
			return nil
		})
	if err != nil {
		return p, err
	}
	err = s.queryAll(ctx, `SELECT from_zone, to_zone, position, action, src_group, dst_group, src_addr, dst_addr, service, why
		FROM fw_pair_rules ORDER BY from_zone, to_zone, position, id`,
		func(rows *sql.Rows) error {
			var r domain.FWPairRule
			if err := rows.Scan(&r.FromZone, &r.ToZone, &r.Position, &r.Action, &r.SrcGroup,
				&r.DstGroup, &r.SrcAddr, &r.DstAddr, &r.Service, &r.Why); err != nil {
				return err
			}
			p.PairRules = append(p.PairRules, r)
			return nil
		})
	if err != nil {
		return p, err
	}
	err = s.queryAll(ctx, `SELECT from_zone, to_zone, action FROM fw_pair_defaults ORDER BY from_zone, to_zone`,
		func(rows *sql.Rows) error {
			var d domain.FWPairDefault
			if err := rows.Scan(&d.FromZone, &d.ToZone, &d.Action); err != nil {
				return err
			}
			p.PairDefaults = append(p.PairDefaults, d)
			return nil
		})
	if err != nil {
		return p, err
	}
	err = s.queryAll(ctx, `SELECT name, device, from_zone, to_addr, service, why FROM fw_publishes ORDER BY name`,
		func(rows *sql.Rows) error {
			var pub domain.FWPublish
			if err := rows.Scan(&pub.Name, &pub.Device, &pub.FromZone, &pub.ToAddr, &pub.Service, &pub.Why); err != nil {
				return err
			}
			p.Publishes = append(p.Publishes, pub)
			return nil
		})
	if err != nil {
		return p, err
	}
	err = s.queryAll(ctx, `SELECT name, from_zone, from_group, from_addr, from_device, to_zone, to_group, to_addr, to_device, service, expect
		FROM fw_tests ORDER BY id`,
		func(rows *sql.Rows) error {
			var t domain.FWTest
			if err := rows.Scan(&t.Name, &t.From.Zone, &t.From.Group, &t.From.Address, &t.From.Device,
				&t.To.Zone, &t.To.Group, &t.To.Address, &t.To.Device, &t.Service, &t.Expect); err != nil {
				return err
			}
			p.Tests = append(p.Tests, t)
			return nil
		})
	if err != nil {
		return p, err
	}

	var mgmt string
	err = s.db.QueryRowContext(ctx, `SELECT value FROM fw_settings WHERE key = 'mgmt_sources'`).Scan(&mgmt)
	switch {
	case err == sql.ErrNoRows:
	case err != nil:
		return p, err
	default:
		if err := json.Unmarshal([]byte(mgmt), &p.MgmtSources); err != nil {
			return p, fmt.Errorf("mgmt_sources: %w", err)
		}
	}
	return p, nil
}

func (s *Store) queryAll(ctx context.Context, q string, scan func(*sql.Rows) error) error {
	rows, err := s.db.QueryContext(ctx, q)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := scan(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// AddFWGroupMember adds (or refreshes) one address in a group — the daily
// membership operation, without round-tripping the whole document. The group
// must already exist in the policy.
func (s *Store) AddFWGroupMember(ctx context.Context, m domain.FWGroupMember) error {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM fw_groups WHERE name = ?`, m.Group).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("no such group %q in the firewall policy", m.Group)
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO fw_group_members (grp, address, comment, expires_at) VALUES (?, ?, ?, ?)
		 ON CONFLICT (grp, address) DO UPDATE SET comment = excluded.comment, expires_at = excluded.expires_at`,
		m.Group, m.Address, m.Comment, rfc3339OrEmpty(m.ExpiresAt))
	return err
}

// RemoveFWGroupMember removes one address from a group. ok=false means it was
// not a member.
func (s *Store) RemoveFWGroupMember(ctx context.Context, group, address string) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM fw_group_members WHERE grp = ? AND address = ?`, group, address)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// BindFWZone binds one interface or subnet to a zone on a device. The UNIQUE
// constraint enforces exclusivity: rebinding a value already bound to another
// zone on the same device fails rather than silently moving it.
func (s *Store) BindFWZone(ctx context.Context, b domain.FWZoneBinding) error {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM fw_zones WHERE name = ?`, b.Zone).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("no such zone %q in the firewall policy", b.Zone)
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO fw_zone_bindings (zone, device, kind, value) VALUES (?, ?, ?, ?)`,
		b.Zone, b.Device, b.Kind, b.Value)
	return err
}

// UnbindFWZone removes exactly the given binding. ok=false means it did not
// exist — including when the interface is bound, but to a different zone.
func (s *Store) UnbindFWZone(ctx context.Context, b domain.FWZoneBinding) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM fw_zone_bindings WHERE zone = ? AND device = ? AND kind = ? AND value = ?`,
		b.Zone, b.Device, b.Kind, b.Value)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// AddFWRevision snapshots the policy document. Callers write one after every
// mutation batch so history stays diffable and revertible.
func (s *Store) AddFWRevision(ctx context.Context, author, note, yaml string) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO fw_revisions (created_at, author, note, yaml) VALUES (?, ?, ?, ?)`,
		now(), author, note, yaml)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListFWRevisions returns revision metadata (no bodies), newest first.
func (s *Store) ListFWRevisions(ctx context.Context, limit int) ([]domain.FWRevision, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, created_at, author, note FROM fw_revisions ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.FWRevision
	for rows.Next() {
		var r domain.FWRevision
		var at string
		if err := rows.Scan(&r.ID, &at, &r.Author, &r.Note); err != nil {
			return nil, err
		}
		r.CreatedAt, _ = time.Parse(time.RFC3339, at)
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetFWRevision returns one full revision, including the document body.
func (s *Store) GetFWRevision(ctx context.Context, id int64) (domain.FWRevision, error) {
	var r domain.FWRevision
	var at string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, created_at, author, note, yaml FROM fw_revisions WHERE id = ?`, id).
		Scan(&r.ID, &at, &r.Author, &r.Note, &r.YAML)
	if err != nil {
		return r, err
	}
	r.CreatedAt, _ = time.Parse(time.RFC3339, at)
	return r, nil
}
