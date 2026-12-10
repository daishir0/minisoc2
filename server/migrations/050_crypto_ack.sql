-- Accepted crypto findings: a per (host, key, rule) acknowledgement that suppresses the DAILY re-alert for
-- a known/accepted crypto issue (e.g. a legacy DSA SSH host key the operator chose to keep). The crypto
-- scan dedupes alerts per day (crypto:<host>:<key>:<rule>:<date>), so acking one day never stops the next
-- day's identical alert+mail. suppress_key is that dedupe stem WITHOUT the trailing date; the scanner skips
-- any finding whose stem is listed here. Removing the row re-arms alerting.
CREATE TABLE IF NOT EXISTS crypto_ack (
  id          bigserial PRIMARY KEY,
  suppress_key text UNIQUE NOT NULL,   -- crypto:<host_id>:<key>:<rule>  (the daily dedupe minus :<date>)
  host_id     uuid,
  label       text,                    -- human label (the alert title at suppress time), for the UI list
  note        text,
  created_by  text,
  created_at  timestamptz NOT NULL DEFAULT now()
);
