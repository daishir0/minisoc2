-- Show the application core version alongside the stack badge (e.g. "EC-CUBE 4.3.1", "WordPress 7.2").
-- Populated at match time from the system's core package; blank when unknown or not an app with a core.
ALTER TABLE systems ADD COLUMN IF NOT EXISTS stack_version text NOT NULL DEFAULT '';
