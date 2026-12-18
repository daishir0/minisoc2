-- Language-runtime posture (php/python/ruby/nodejs/…): track each release cycle's latest patch and EOL from
-- endoflife.date, so a raw interpreter on shared hosting (ecosystem 'runtime', not an OS package) can still be
-- flagged when it is behind the latest security release or past end-of-life. Generic/portable.
CREATE TABLE IF NOT EXISTS runtime_releases (
  product    text NOT NULL,            -- endoflife.date product id (php/python/ruby/nodejs/go/perl)
  cycle      text NOT NULL,            -- release line, e.g. "8.3"
  latest     text NOT NULL DEFAULT '', -- latest patch in the cycle, e.g. "8.3.38"
  eol        text NOT NULL DEFAULT '', -- eol date (YYYY-MM-DD) or 'true'/'false'
  support    text NOT NULL DEFAULT '', -- active-support end date or 'false'
  fetched_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (product, cycle)
);
