-- +goose Up
ALTER TABLE syncs ADD COLUMN last_applied timestamptz, ADD COLUMN last_guarded_run timestamptz;
-- The old native writer recorded this diagnostic only after committing the
-- additive snapshot. Other failed attempts provide no evidence of an apply.
UPDATE syncs SET last_applied = GREATEST(last_ok, last_run + duration_ms * interval '1 millisecond'),
                 last_guarded_run = last_run
 WHERE error LIKE 'suspicious shrink: %';

-- +goose Down
ALTER TABLE syncs DROP COLUMN last_guarded_run, DROP COLUMN last_applied;
