-- Long-term process "peak" rollup: for each host and hour, the single busiest scan within that hour (by
-- total %CPU) and who caused it. Raw host_proc keeps only the recent detail window (short-term, high
-- volume); this compact hourly row keeps the "heaviest moment and its offenders" for a long lookback so a
-- past spike can still be explained. Populated by the worker from host_proc before pruning; one row per
-- (host, hour). Generic/portable.
CREATE TABLE IF NOT EXISTS host_proc_peak (
  host_id      uuid NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  hour         timestamptz NOT NULL,          -- date_trunc('hour', scanned_at)
  scanned_at   timestamptz NOT NULL,          -- the peak scan within the hour (max total CPU)
  cpu_total    integer NOT NULL DEFAULT 0,    -- sum of %CPU across processes at the peak scan
  ncpu         integer NOT NULL DEFAULT 0,    -- cores (ceiling = ncpu*100 %)
  procs        integer NOT NULL DEFAULT 0,    -- process count at the peak scan
  rss_total_kb bigint  NOT NULL DEFAULT 0,    -- summed RSS at the peak scan
  mem_used_mb  integer NOT NULL DEFAULT 0,
  mem_total_mb integer NOT NULL DEFAULT 0,
  swap_used_mb integer NOT NULL DEFAULT 0,
  top          jsonb   NOT NULL DEFAULT '[]', -- [{pid,usr,cmd,cpu,rss_kb}] top offenders by %CPU at the peak scan
  PRIMARY KEY (host_id, hour)
);
CREATE INDEX IF NOT EXISTS host_proc_peak_host_hour ON host_proc_peak (host_id, hour DESC);
CREATE INDEX IF NOT EXISTS host_proc_peak_pruned ON host_proc_peak (hour);
