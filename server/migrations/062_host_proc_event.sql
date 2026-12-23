-- Process lifecycle history derived from the process snapshots: one row per observed process instance,
-- with its start time (computed from ps etime, so it is accurate even for processes already running when
-- monitoring began), the last time it was seen, and when it ended (first snapshot it was absent). Lets the
-- console show "what started / ended and when" and trace a process back later. Compact (events, not every
-- snapshot), kept long; raw host_proc stays short-term.
CREATE TABLE IF NOT EXISTS host_proc_event (
  id         bigserial PRIMARY KEY,
  host_id    uuid NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  pid        int  NOT NULL,
  ppid       int,
  usr        text,
  cmd        text,
  started_at timestamptz NOT NULL,   -- snapshot_time − etime (minute-truncated for a stable key)
  last_seen  timestamptz NOT NULL,
  ended_at   timestamptz             -- NULL = still running
);
-- Stable identity for one process instance: host + pid + its start minute (pid reuse after a restart gets a
-- new start time → a new row).
CREATE UNIQUE INDEX IF NOT EXISTS host_proc_event_u ON host_proc_event(host_id, pid, started_at);
CREATE INDEX IF NOT EXISTS host_proc_event_recent ON host_proc_event(host_id, last_seen DESC);
