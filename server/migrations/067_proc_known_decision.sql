-- Process monitoring: record who decided that a process is normal (or not), and stop treating "./script"
-- and "script" as two different processes.
-- Expand only: three nullable columns. The data step folds rows whose identity only differs by a leading
-- "./" into one row (the code now builds identities without it). Older code keeps working; after a rollback
-- it would simply learn the "./" form again as a newcomer.
ALTER TABLE host_proc_known ADD COLUMN IF NOT EXISTS decided_by text;
ALTER TABLE host_proc_known ADD COLUMN IF NOT EXISTS decided_at timestamptz;
ALTER TABLE host_proc_known ADD COLUMN IF NOT EXISTS note text;

WITH old AS (
  SELECT host_id, usr, ident, regexp_replace(ident, '^(\S+) (\./+)+', '\1 ') AS nid,
         first_seen, last_seen, seen_scans, cpu_sum, cpu_max, rss_max_kb, normal
  FROM host_proc_known WHERE ident ~ '^\S+ (\./+)+[^/ ]'
), agg AS (
  SELECT host_id, nid, usr, min(first_seen) AS first_seen, max(last_seen) AS last_seen, sum(seen_scans)::int AS seen_scans,
         sum(cpu_sum) AS cpu_sum, max(cpu_max) AS cpu_max, max(rss_max_kb) AS rss_max_kb, bool_or(normal) AS normal
  FROM old GROUP BY host_id, nid, usr
), up AS (
  INSERT INTO host_proc_known(host_id, ident, usr, first_seen, last_seen, seen_scans, cpu_sum, cpu_max, rss_max_kb, normal)
  SELECT host_id, nid, usr, first_seen, last_seen, seen_scans, cpu_sum, cpu_max, rss_max_kb, normal FROM agg
  ON CONFLICT (host_id, ident, usr) DO UPDATE SET
    first_seen = LEAST(host_proc_known.first_seen, EXCLUDED.first_seen), last_seen = GREATEST(host_proc_known.last_seen, EXCLUDED.last_seen),
    seen_scans = host_proc_known.seen_scans + EXCLUDED.seen_scans, cpu_sum = host_proc_known.cpu_sum + EXCLUDED.cpu_sum,
    cpu_max = GREATEST(host_proc_known.cpu_max, EXCLUDED.cpu_max), rss_max_kb = GREATEST(host_proc_known.rss_max_kb, EXCLUDED.rss_max_kb),
    -- the same script was already normal under its other spelling: an operator's explicit decision wins
    normal = CASE WHEN host_proc_known.decided_at IS NOT NULL THEN host_proc_known.normal ELSE host_proc_known.normal OR EXCLUDED.normal END
  RETURNING 1
)
DELETE FROM host_proc_known k USING old o
WHERE k.host_id = o.host_id AND k.ident = o.ident AND k.usr = o.usr;
