-- Maintenance-window signals for correlation false-positive suppression. Set at ingest time (where the
-- report's uptime and package set are available), read by correlate.ts against policy.maintenanceWindowMin:
--   boot_at            = approximate last boot (now() - uptimeSec); a recent reboot means the host just
--                        rebooted (deleted-binary findings clear on reboot, so they are expected around it).
--   os_pkg_fp          = fingerprint of the OS package set (name@version); a change means packages were
--   os_pkg_changed_at    installed/upgraded/removed → "maintenance" (deleted-libs held by old procs, log churn).
ALTER TABLE hosts ADD COLUMN IF NOT EXISTS boot_at timestamptz;
ALTER TABLE hosts ADD COLUMN IF NOT EXISTS os_pkg_fp text;
ALTER TABLE hosts ADD COLUMN IF NOT EXISTS os_pkg_changed_at timestamptz;
