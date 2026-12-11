-- A firewall plan is a change plan the engine must not let through without
-- the recovery watchdog: a policy that cuts the management path is exactly
-- the mistake the watchdog exists to undo, and an operator who forgets
-- --require-watchdog on the second phase should not be able to lock a router.
-- The kind rides on the plan so the apply path enforces it without the caller
-- having to remember. Existing plans are plain ('') changes.
ALTER TABLE change_plans ADD COLUMN kind TEXT NOT NULL DEFAULT '';
