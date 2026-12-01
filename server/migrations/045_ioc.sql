-- Threat-intelligence indicators (IoC) ingested from public feeds (abuse.ch Feodo C2, blocklist.de
-- attackers, Tor exit nodes). Collected log IPs (inbound) and outbound connection destinations are matched
-- against this table (kind='intel' alerts). Plain IPs only in this version; re-affirmed on each refresh and
-- pruned when a feed stops listing them. Generic/portable: no host-specific data.
CREATE TABLE IF NOT EXISTS ioc_indicators (
  itype      text NOT NULL,                 -- 'ip' (future: 'domain')
  value      text NOT NULL,
  source     text NOT NULL,                 -- feed name
  category   text NOT NULL DEFAULT '',      -- c2 / scanner / tor / spam / malware
  first_seen timestamptz NOT NULL DEFAULT now(),
  last_seen  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (itype, value, source)
);
CREATE INDEX IF NOT EXISTS ioc_value ON ioc_indicators (itype, value);
