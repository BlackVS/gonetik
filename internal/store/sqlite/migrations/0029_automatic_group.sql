ALTER TABLE device_groups ADD COLUMN kind TEXT NOT NULL DEFAULT 'explicit'
  CHECK (kind IN ('explicit', 'ungrouped'));

-- Reserve a name that cannot activate an existing unresolved job selector.
WITH RECURSIVE candidates(n, name) AS (
  SELECT 1, 'Default (automatic)'
  UNION ALL
  SELECT n + 1, 'Default (automatic) ' || (n + 1) FROM candidates
  WHERE EXISTS (SELECT 1 FROM device_groups WHERE name = candidates.name)
     OR EXISTS (SELECT 1 FROM job_definitions j, json_each(j.target_selector, '$.groups') v
                WHERE v.value = candidates.name)
)
INSERT INTO device_groups (name, is_canary, kind)
SELECT name, 0, 'ungrouped' FROM candidates ORDER BY n DESC LIMIT 1;

CREATE UNIQUE INDEX one_automatic_group ON device_groups(kind) WHERE kind = 'ungrouped';

-- A single read contract for counts, membership and target resolution.
CREATE VIEW effective_group_members AS
SELECT group_id, device_id FROM device_group_members
UNION ALL
SELECT g.id, d.id FROM device_groups g CROSS JOIN devices d
WHERE g.kind = 'ungrouped'
  AND NOT EXISTS (SELECT 1 FROM device_group_members m WHERE m.device_id = d.id);

CREATE TRIGGER protect_automatic_group_delete BEFORE DELETE ON device_groups
WHEN OLD.kind = 'ungrouped'
BEGIN SELECT RAISE(ABORT, 'automatic group is protected'); END;

CREATE TRIGGER protect_automatic_group_update BEFORE UPDATE ON device_groups
WHEN OLD.kind = 'ungrouped' OR NEW.kind != OLD.kind
  OR EXISTS (SELECT 1 FROM device_groups g WHERE g.kind = 'ungrouped'
             AND (g.id = NEW.id OR g.name = NEW.name))
BEGIN SELECT RAISE(ABORT, 'automatic group is protected'); END;

-- Also guard INSERT OR REPLACE, whose implicit delete need not fire delete triggers.
CREATE TRIGGER protect_automatic_group_insert BEFORE INSERT ON device_groups
WHEN NEW.kind = 'ungrouped'
  OR EXISTS (SELECT 1 FROM device_groups g WHERE g.kind = 'ungrouped'
             AND (g.id = NEW.id OR g.name = NEW.name))
BEGIN SELECT RAISE(ABORT, 'automatic group is protected'); END;

CREATE TRIGGER automatic_members_insert BEFORE INSERT ON device_group_members
WHEN EXISTS (SELECT 1 FROM device_groups WHERE id = NEW.group_id AND kind = 'ungrouped')
BEGIN SELECT RAISE(ABORT, 'automatic membership cannot be edited'); END;
CREATE TRIGGER automatic_members_update BEFORE UPDATE ON device_group_members
WHEN EXISTS (SELECT 1 FROM device_groups WHERE id = NEW.group_id AND kind = 'ungrouped')
BEGIN SELECT RAISE(ABORT, 'automatic membership cannot be edited'); END;

CREATE TRIGGER automatic_canary_insert BEFORE INSERT ON update_campaigns
WHEN EXISTS (SELECT 1 FROM device_groups WHERE id = NEW.canary_group_id AND kind = 'ungrouped')
BEGIN SELECT RAISE(ABORT, 'automatic group cannot be a canary group'); END;
CREATE TRIGGER automatic_canary_update BEFORE UPDATE OF canary_group_id ON update_campaigns
WHEN EXISTS (SELECT 1 FROM device_groups WHERE id = NEW.canary_group_id AND kind = 'ungrouped')
BEGIN SELECT RAISE(ABORT, 'automatic group cannot be a canary group'); END;
