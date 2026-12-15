-- WordPress vulnerability feed (core / plugins / themes), keyed by software slug + affected version range.
-- Base source is the free Wordfence Intelligence feed (CVE-tagged); an optional WPScan API key adds a second
-- source. Matched against host_packages whose ecosystem is WordPress / WordPress:plugin / WordPress:theme.
CREATE TABLE IF NOT EXISTS wp_vulns (
  source        text NOT NULL,              -- 'wordfence' | 'wpscan'
  id            text NOT NULL,              -- feed entry id
  software_type text NOT NULL,              -- 'core' | 'plugin' | 'theme'
  slug          text NOT NULL,              -- wordpress.org slug ('wordpress' for core)
  from_version  text NOT NULL DEFAULT '*',
  from_incl     boolean NOT NULL DEFAULT true,
  to_version    text NOT NULL DEFAULT '*',
  to_incl       boolean NOT NULL DEFAULT false,
  fixed         text NOT NULL DEFAULT '',
  cve           text NOT NULL DEFAULT '',
  cvss          numeric(3,1),
  severity      text NOT NULL DEFAULT 'medium',
  title         text NOT NULL DEFAULT '',
  PRIMARY KEY (source, id, software_type, slug, from_version, to_version)
);
CREATE INDEX IF NOT EXISTS wp_vulns_lookup ON wp_vulns(software_type, slug);
