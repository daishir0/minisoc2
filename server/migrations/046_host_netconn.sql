-- Established outbound TCP connections per host (latest snapshot, replaced each report). Remote endpoints
-- are matched against threat-intel feeds (ID8 → kind='netconn' alerts) and shown on the 不審な通信先 view.
-- pid/exe are best-effort (root resolves them). Portable: no host-specific data.
CREATE TABLE IF NOT EXISTS host_netconn (
  host_id    uuid NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  scanned_at timestamptz NOT NULL,
  raddr      text NOT NULL,
  rport      int  NOT NULL DEFAULT 0,
  laddr      text NOT NULL DEFAULT '',
  lport      int  NOT NULL DEFAULT 0,
  pid        int NOT NULL DEFAULT 0,
  exe        text,
  cmd        text NOT NULL DEFAULT '',
  PRIMARY KEY (host_id, raddr, rport, pid)
);
CREATE INDEX IF NOT EXISTS host_netconn_host ON host_netconn (host_id);
