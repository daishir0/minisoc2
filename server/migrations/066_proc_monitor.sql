-- Process monitoring: a per-host collect/alert mode, learned "normal" figures, and user-set alert criteria.
-- Expand only (new tables; nothing existing is altered), so older code keeps working and a rollback is
-- just redeploying the previous build.
--   host_procmon     per-host mode + criteria. No row = alert mode with no extra criteria (prior behaviour).
--   host_cpu_sample  one total-CPU figure per process scan, kept longer than the raw host_proc snapshots so
--                    the "normal" statistics (median / 95th percentile / per-hour) span the learning window.
--   host_proc_known  the processes seen on a host ("normal list") with simple usage figures; normal=false
--                    marks one the operator wants to be told about while it runs in alert mode.
CREATE TABLE IF NOT EXISTS host_procmon (
  host_id        uuid PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
  mode           text NOT NULL DEFAULT 'alert' CHECK (mode IN ('collect', 'alert')),
  mode_since     timestamptz NOT NULL DEFAULT now(),
  cpu_on         boolean NOT NULL DEFAULT false,
  cpu_threshold  integer NOT NULL DEFAULT 80,   -- % of the host's total CPU capacity
  cpu_minutes    integer NOT NULL DEFAULT 10,   -- how long it must stay at/above the threshold
  notify_unknown boolean NOT NULL DEFAULT false,
  updated_at     timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS host_cpu_sample (
  host_id    uuid NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  scanned_at timestamptz NOT NULL,
  cpu_pct    real NOT NULL DEFAULT 0,           -- sum of %CPU / cores, capped at 100
  procs      integer NOT NULL DEFAULT 0,
  PRIMARY KEY (host_id, scanned_at)
);
CREATE INDEX IF NOT EXISTS host_cpu_sample_pruned ON host_cpu_sample (scanned_at);

CREATE TABLE IF NOT EXISTS host_proc_known (
  host_id    uuid NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  ident      text NOT NULL,                     -- procIdent(exe, cmd): executable (+ script for interpreters)
  usr        text NOT NULL DEFAULT '',
  first_seen timestamptz NOT NULL,
  last_seen  timestamptz NOT NULL,
  seen_scans integer NOT NULL DEFAULT 1,        -- learning passes in which it was running
  cpu_sum    double precision NOT NULL DEFAULT 0, -- sum of its %CPU over those passes (avg = cpu_sum / seen_scans)
  cpu_max    real NOT NULL DEFAULT 0,
  rss_max_kb bigint NOT NULL DEFAULT 0,
  normal     boolean NOT NULL DEFAULT true,
  PRIMARY KEY (host_id, ident, usr)
);
