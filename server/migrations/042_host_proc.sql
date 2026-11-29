-- Point-in-time process snapshots (ps) per host, kept as a short time series so a PID can be tracked over
-- time (CPU / memory trend) and suspicious processes flagged. Pruned in housekeeping.
CREATE TABLE IF NOT EXISTS host_proc (
  host_id    uuid NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  scanned_at timestamptz NOT NULL,
  pid        integer NOT NULL,
  ppid       integer NOT NULL DEFAULT 0,
  usr        text NOT NULL DEFAULT '',
  cpu        real NOT NULL DEFAULT 0,       -- %CPU
  rss_kb     bigint NOT NULL DEFAULT 0,     -- resident memory, KB
  vsz_kb     bigint NOT NULL DEFAULT 0,
  stat       text NOT NULL DEFAULT '',
  etime      text NOT NULL DEFAULT '',      -- elapsed since start
  exe        text,
  deleted    boolean NOT NULL DEFAULT false,
  cmd        text NOT NULL DEFAULT '',
  PRIMARY KEY (host_id, scanned_at, pid)
);
CREATE INDEX IF NOT EXISTS host_proc_host_time ON host_proc (host_id, scanned_at DESC);
CREATE INDEX IF NOT EXISTS host_proc_pruned ON host_proc (scanned_at);
