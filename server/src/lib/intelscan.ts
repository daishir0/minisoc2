// Inbound threat-intel scan (ID1): take the source IPs minisoc2 already collected in web access logs and
// match them against the IoC feeds (ioc.ts), raising kind='intel' alerts for known-bad sources. Covers
// pull hosts too: where web_ip_daily is empty (e.g. さくら), it extracts the leading IP from raw access-log
// lines so their traffic is matched the same way. Server-side, so it is host-type agnostic.
import { q } from './db';
import { raiseAlert } from './alerts';
import { matchIps } from './ioc';

const SEV: Record<string, 'critical' | 'high' | 'medium'> = { c2: 'critical', malware: 'critical', scanner: 'high', spam: 'medium', tor: 'medium' };
const CAT_LABEL: Record<string, string> = { c2: 'C2', malware: 'マルウェア', scanner: '攻撃/探索', spam: 'スパム', tor: 'Tor出口' };

interface Row { host_id: string; name: string; ip: string; note: string }

export async function scanIntel(): Promise<number> {
  const today = new Date().toISOString().slice(0, 10);
  // A) structured per-IP daily rollup (push hosts) — distinct IP with its request volume.
  const rowsA = await q<Row>(
    `SELECT w.host_id, h.name, w.ip, ('access_log ' || sum(w.req) || 'req/日') AS note
     FROM web_ip_daily w JOIN hosts h ON h.id=w.host_id
     WHERE w.day >= current_date - 1 AND NOT h.disabled
     GROUP BY w.host_id, h.name, w.ip`);
  // B) pull/other hosts with access logs but no rollup: pull the leading IPv4 from raw access-log lines.
  const rowsB = await q<Row>(
    `SELECT r.host_id, h.name, substring(r.message from '^(\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3})') AS ip, 'access_log' AS note
     FROM raw_logs r JOIN hosts h ON h.id=r.host_id
     WHERE r.received_at > now() - interval '1 day' AND r.source ~* 'access[_.]log' AND NOT h.disabled
       AND r.host_id NOT IN (SELECT DISTINCT host_id FROM web_ip_daily WHERE day >= current_date - 1)
     GROUP BY r.host_id, h.name, ip
     LIMIT 20000`);
  const rows = [...rowsA, ...rowsB].filter((r) => r.ip);
  if (!rows.length) return 0;

  const hits = await matchIps(rows.map((r) => r.ip));
  if (!hits.size) return 0;
  let n = 0;
  for (const r of rows) {
    const h = hits.get(r.ip);
    if (!h?.length) continue;
    // Worst category wins the severity; list the feeds that flagged it.
    const cat = (h.map((x) => x.category).sort((a, b) => (SEV[b] === 'critical' ? 1 : 0) - (SEV[a] === 'critical' ? 1 : 0))[0]) ?? '';
    const sev = SEV[cat] ?? 'high';
    const sources = [...new Set(h.map((x) => x.source))].join(', ');
    await raiseAlert({
      kind: 'intel', severity: sev, hostId: r.host_id,
      title: `[${r.name}] 既知悪性の通信元：${r.ip}（${CAT_LABEL[cat] ?? (cat || '悪性')}）`,
      detail: `受信ログで観測（${r.note}）。脅威インテリ照合：${sources}。READ-ONLY調査を推奨（遮断は自動では行いません）。`,
      dedupeKey: `intel:${r.host_id}:${r.ip}:${today}`,
    });
    n++;
  }
  return n;
}
