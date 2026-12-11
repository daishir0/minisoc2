-- Accepted process findings ("今後は通知しない（承知）"): a known/benign suspicious-process finding
-- (e.g. a long-running binary left as "deleted" after an in-place update) that should stop re-alerting
-- every day. Mirrors crypto_ack. suppress_key is the finding's dedupe stem WITHOUT the trailing date, so
-- it is pid- and day-independent (e.g. "proc:<host>:deleted-exe:/usr/sbin/foo" or "drift:<host>:<exe>").
CREATE TABLE IF NOT EXISTS proc_ack (
  id          serial PRIMARY KEY,
  suppress_key text NOT NULL UNIQUE,
  host_id     uuid REFERENCES hosts(id) ON DELETE CASCADE,
  label       text,
  note        text,
  created_by  text,
  created_at  timestamptz NOT NULL DEFAULT now()
);
