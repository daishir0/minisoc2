-- Crypto posture per host: SSH host keys and TLS endpoints/certs (latest snapshot, replaced each daily
-- collection). Drives the 資産 ▸ 暗号/鍵 view, weak-key / expiry detection, and the kind:'crypto' alerts.
CREATE TABLE IF NOT EXISTS host_crypto (
  host_id    uuid NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  kind       text NOT NULL,                 -- 'tls' | 'ssh'
  vhost      text NOT NULL DEFAULT '',      -- TLS: server name; SSH: key file
  cert_cn    text NOT NULL DEFAULT '',
  san        text[] NOT NULL DEFAULT '{}',
  key_algo   text NOT NULL DEFAULT '',      -- RSA / ECDSA / Ed25519
  key_bits   int  NOT NULL DEFAULT 0,
  sig_algo   text NOT NULL DEFAULT '',
  not_before timestamptz,
  not_after  timestamptz,
  protocols  text[] NOT NULL DEFAULT '{}',
  pfs        boolean NOT NULL DEFAULT false,
  cipher     text NOT NULL DEFAULT '',
  hsts       boolean NOT NULL DEFAULT false,
  cert_fp    text NOT NULL DEFAULT '',
  grade      text NOT NULL DEFAULT '',
  scanned_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (host_id, kind, vhost)
);
CREATE INDEX IF NOT EXISTS host_crypto_host ON host_crypto (host_id);
