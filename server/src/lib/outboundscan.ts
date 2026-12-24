// Outbound threat-intel scan (ID8): match the remote endpoints of established connections (host_netconn)
// against IoC feeds and raise kind='netconn' alerts. A server connecting to a known C2 is high-confidence
// compromise. Process attribution (exe/cmd) is included when the agent could resolve it. Server-side.
import { q } from './db';
import { raiseAlert } from './alerts';
import { matchIps } from './ioc';
import { getPolicy } from './settings';
import { isTrusted } from './ipallow';

const SEV: Record<string, 'critical' | 'high' | 'medium'> = { c2: 'critical', malware: 'critical', scanner: 'medium', spam: 'low' as 'medium', tor: 'medium' };
const CAT_LABEL: Record<string, string> = { c2: 'C2', malware: 'マルウェア', scanner: '攻撃基盤', spam: 'スパム', tor: 'Tor' };

interface Row { host_id: string; name: string; raddr: string; rport: number; exe: string | null; cmd: string }

export async function scanOutbound(): Promise<number> {
  const rows = await q<Row>(
    `SELECT n.host_id, h.name, n.raddr, n.rport, n.exe, n.cmd
     FROM host_netconn n JOIN hosts h ON h.id=n.host_id WHERE NOT h.disabled`);
  if (!rows.length) return 0; // nothing scanned — do not reconcile (transient empty)
  const hits = await matchIps(rows.map((r) => r.raddr));
  const trusted = (await getPolicy()).trustedIps ?? [];
  let n = 0;
  // dedupe_key is STABLE per (host, dest) — NO scan date — so a persistent connection to a bad endpoint is
  // one alert, not a new one each day. Every current hit's key is collected; afterwards, open netconn alerts
  // for scanned hosts whose endpoint no longer matches a feed (connection gone, IoC expired) are resolved.
  const currentKeys = new Set<string>();
  for (const r of rows) {
    const h = hits.get(r.raddr);
    if (!h?.length) continue;
    if (isTrusted(r.raddr, trusted)) continue; // trusted network — not a threat
    const cat = h.map((x) => x.category).includes('c2') ? 'c2' : (h[0]?.category ?? '');
    const sev = SEV[cat] ?? 'high';
    const sources = [...new Set(h.map((x) => x.source))].join(', ');
    const proc = r.exe || r.cmd ? `（${r.cmd || r.exe}）` : '';
    // Dedupe per (host, dest) — the process may churn but the dest is the signal.
    const key = `netconn:${r.host_id}:${r.raddr}`;
    if (currentKeys.has(key)) continue;
    currentKeys.add(key);
    await raiseAlert({
      kind: 'netconn', severity: sev, hostId: r.host_id,
      title: `[${r.name}] 不審な外部通信：${r.raddr}:${r.rport}${proc}（${CAT_LABEL[cat] ?? (cat || '悪性')}）`,
      detail: `送信接続の宛先が脅威インテリに一致：${sources}。感染後のC2/データ送出の疑い。READ-ONLY調査を推奨（遮断は自動では行いません）。`,
      dedupeKey: key,
    });
    n++;
  }
  // Reconcile: a scanned host's open netconn alerts whose endpoint is no longer a current hit are resolved.
  const scannedHosts = [...new Set(rows.map((r) => r.host_id))];
  if (scannedHosts.length) {
    await q("UPDATE alerts SET status='resolved' WHERE kind='netconn' AND status='open' AND host_id = ANY($1) AND dedupe_key <> ALL($2)", [scannedHosts, [...currentKeys]]);
  }
  return n;
}
