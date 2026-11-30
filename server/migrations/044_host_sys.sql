-- System resource snapshot per host per scan (aligned with host_proc.scanned_at): total/used memory and
-- swap (MB) and CPU core count. Lets the process dashboard draw real ceilings (physical RAM, cores×100%)
-- and show actual used RAM + swap instead of only summed RSS. Pruned alongside host_proc in housekeeping.
CREATE TABLE IF NOT EXISTS host_sys (
  host_id      uuid NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  scanned_at   timestamptz NOT NULL,
  mem_total_mb integer NOT NULL DEFAULT 0,
  mem_used_mb  integer NOT NULL DEFAULT 0,   -- MemTotal − MemAvailable
  swap_total_mb integer NOT NULL DEFAULT 0,
  swap_used_mb integer NOT NULL DEFAULT 0,   -- SwapTotal − SwapFree
  ncpu         integer NOT NULL DEFAULT 0,
  PRIMARY KEY (host_id, scanned_at)
);
CREATE INDEX IF NOT EXISTS host_sys_pruned ON host_sys (scanned_at);
