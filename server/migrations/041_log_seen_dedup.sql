-- Idempotent log ingestion: remember a short-lived content hash of every ingested line so a re-sent
-- batch (e.g. an agent whose cursor could not be committed because an upload hit the server mid-restart)
-- is NOT counted twice into log_daily / log_rule_daily / web_daily. Pruned to a few days in housekeeping.
-- (Named ingest_dedup to avoid the existing log_seen table, which holds rule "first-seen" baselines.)
CREATE TABLE IF NOT EXISTS ingest_dedup (
  host_id uuid NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  hash    bytea NOT NULL,                 -- md5(ts \0 source \0 message)
  seen_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (host_id, hash)
);
CREATE INDEX IF NOT EXISTS ingest_dedup_pruned ON ingest_dedup (seen_at);
