-- 資産 ▸ ストレージ: per-host mounted-filesystem usage (df), collected by the agent / pull SSH.
-- host_disk  = the latest snapshot per host+mount (the usage bars). Replaced on every report.
-- disk_daily = one row per host+mount+day (the trend + fill-up projection). Last write of the day wins.
CREATE TABLE IF NOT EXISTS host_disk (
  host_id    uuid NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  mount      text NOT NULL,
  fstype     text NOT NULL DEFAULT '',
  total_kb   bigint NOT NULL DEFAULT 0,
  used_kb    bigint NOT NULL DEFAULT 0,
  avail_kb   bigint NOT NULL DEFAULT 0,
  scanned_at timestamptz NOT NULL,
  PRIMARY KEY (host_id, mount)
);

CREATE TABLE IF NOT EXISTS disk_daily (
  host_id  uuid NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  day      date NOT NULL,
  mount    text NOT NULL,
  total_kb bigint NOT NULL DEFAULT 0,
  used_kb  bigint NOT NULL DEFAULT 0,
  PRIMARY KEY (host_id, day, mount)
);
CREATE INDEX IF NOT EXISTS disk_daily_day ON disk_daily(day DESC);
