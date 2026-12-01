// Threat-intelligence (IoC) feed engine. Fetches public IP blocklists and stores them in ioc_indicators,
// then lets the inbound-log and outbound-connection scanners ask "is this IP known-bad?". Dependency-free
// (global fetch). Generic/portable — no host-specific config. Feeds are plain one-IP-per-line text; API-key
// feeds are intentionally omitted so this works out of the box.
import { q } from './db';

interface Feed { name: string; url: string; category: string }
const FEEDS: Feed[] = [
  { name: 'abuse.ch Feodo', url: 'https://feodotracker.abuse.ch/downloads/ipblocklist.txt', category: 'c2' },
  { name: 'blocklist.de', url: 'https://lists.blocklist.de/lists/all.txt', category: 'scanner' },
  { name: 'Tor exit', url: 'https://check.torproject.org/torbulkexitlist', category: 'tor' },
];
const PRUNE_DAYS = 14; // drop indicators a feed has not re-listed for this long
const IPV4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;

async function fetchText(url: string, ms = 20_000): Promise<string> {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), ms);
  try {
    const r = await fetch(url, { signal: ctl.signal, headers: { 'user-agent': 'minisoc2-ioc' } });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    return await r.text();
  } finally { clearTimeout(t); }
}

async function refreshFeed(f: Feed): Promise<number> {
  const text = await fetchText(f.url);
  const ips = [...new Set(text.split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#') && IPV4.test(l)))].slice(0, 200_000);
  if (!ips.length) throw new Error('no IPs parsed');
  // Upsert in chunks; ON CONFLICT refreshes last_seen so pruning keeps only currently-listed indicators.
  for (let i = 0; i < ips.length; i += 5000) {
    const ch = ips.slice(i, i + 5000);
    await q(
      `INSERT INTO ioc_indicators(itype, value, source, category, last_seen)
       SELECT 'ip', v, $2, $3, now() FROM unnest($1::text[]) v
       ON CONFLICT (itype, value, source) DO UPDATE SET last_seen=now(), category=EXCLUDED.category`,
      [ch, f.name, f.category]);
  }
  await q(`DELETE FROM ioc_indicators WHERE source=$1 AND last_seen < now() - ($2 || ' days')::interval`, [f.name, PRUNE_DAYS]);
  return ips.length;
}

export async function refreshIocFeeds(): Promise<number> {
  let total = 0;
  for (const f of FEEDS) {
    try {
      const n = await refreshFeed(f);
      total += n;
      await q(`INSERT INTO feed_status(name, last_success, item_count, last_error) VALUES ($1, now(), $2, NULL)
               ON CONFLICT (name) DO UPDATE SET last_success=now(), item_count=$2, last_error=NULL`, [`ioc:${f.name}`, n]);
    } catch (e) {
      await q(`INSERT INTO feed_status(name, last_error, last_error_at) VALUES ($1, $2, now())
               ON CONFLICT (name) DO UPDATE SET last_error=$2, last_error_at=now()`, [`ioc:${f.name}`, String(e).slice(0, 200)]);
    }
  }
  return total;
}

export interface IocHit { source: string; category: string }
// Match a batch of IPs → map of ip → hits. Empty input or no indicators yet → empty map.
export async function matchIps(ips: string[]): Promise<Map<string, IocHit[]>> {
  const uniq = [...new Set(ips.filter((x) => IPV4.test(x)))];
  const out = new Map<string, IocHit[]>();
  if (!uniq.length) return out;
  for (const r of await q<{ value: string; source: string; category: string }>(
    `SELECT value, source, category FROM ioc_indicators WHERE itype='ip' AND value = ANY($1)`, [uniq])) {
    const arr = out.get(r.value) ?? [];
    arr.push({ source: r.source, category: r.category });
    out.set(r.value, arr);
  }
  return out;
}

export async function iocCount(): Promise<number> {
  return Number((await q<{ n: string }>(`SELECT count(*) n FROM ioc_indicators`))[0]?.n ?? 0);
}
