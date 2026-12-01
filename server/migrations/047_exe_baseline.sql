-- Per-host baseline of executable paths ever seen running (ID5, execution drift). The first scan seeds the
-- baseline silently; afterwards a path not in the baseline is a first-seen binary → kind='proc' alert, then
-- added to the baseline so it alerts once. Portable: no host-specific data.
CREATE TABLE IF NOT EXISTS host_exe_baseline (
  host_id    uuid NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  exe        text NOT NULL,
  first_seen timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (host_id, exe)
);
