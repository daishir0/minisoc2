-- Whether a runtime cycle's current `latest` is a SECURITY release (carries security fixes). Populated from
-- product-specific feeds that expose it (php.net release tags, nodejs.org dist `security`). When true and a
-- host is behind that latest, the "最新未満" finding is escalated from high to critical so a same-day security
-- release (e.g. PHP 8.4.29) surfaces on the dashboard and is e-mailed. Products without such a feed stay false.
ALTER TABLE runtime_releases ADD COLUMN IF NOT EXISTS security boolean NOT NULL DEFAULT false;
