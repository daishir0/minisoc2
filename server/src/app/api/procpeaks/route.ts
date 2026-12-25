import { currentUser } from '@/lib/auth';
import { q } from '@/lib/db';

// Process load trend for one host, in two switchable modes:
//   - raw  : every ~60s scan's actual value (true load variation; only within the 7-day detail window)
//   - peak : the busiest scan per bucket (never misses a spike; bucket widens with the range so the point
//            count stays bounded and the resolution degrades smoothly instead of jumping)
// Short ranges (≤24h) read raw host_proc; long ranges (7d/30d) read the hourly host_proc_peak rollup and are
// always peak (no raw data that far back). All paths return the same point shape so the client is identical.
const FINE_MIN: Record<string, number> = { '30m': 30, '1h': 60, '3h': 180, '12h': 720, '24h': 1440 };
const LONG: Record<string, { days: number; bucketHours: number }> = { '7d': { days: 7, bucketHours: 1 }, '30d': { days: 30, bucketHours: 2 } };

const base = (cmd: string): string => (cmd.split(' ')[0].split('/').pop() || cmd).slice(0, 24);

interface TopRaw { pid: number; usr: string; cmd: string; cpu: number; rss_kb: number | string }
interface Pt { hour: string; scannedAt: string; label: string; cpu: number; procs: number; rssMb: number; memUsedMb: number; swapUsedMb: number; top: { name: string; cpu: number; rssMb: number }[] }

const p2 = (n: number) => String(n).padStart(2, '0');
const hm = (d: Date) => `${p2(d.getHours())}:${p2(d.getMinutes())}`;
const mdhm = (d: Date) => `${p2(d.getMonth() + 1)}-${p2(d.getDate())} ${p2(d.getHours())}:${p2(d.getMinutes())}`;
const mapTop = (top: TopRaw[] | null) => (top ?? []).map((t) => ({ name: base(t.cmd), cpu: Math.round(Number(t.cpu)), rssMb: Math.round(Number(t.rss_kb) / 1024) }));

function respond(rangeKey: string, mode: string, bucketLabel: string, rawAvailable: boolean, points: Pt[], ncpu: number, memTotalMb: number): Response {
  let peak: { index: number; label: string; scannedAt: string; cpu: number; who: string } | null = null;
  points.forEach((p, i) => {
    if (!peak || p.cpu > peak.cpu) { const who = p.top.slice().sort((a, b) => b.cpu - a.cpu)[0]; peak = { index: i, label: p.label, scannedAt: p.scannedAt, cpu: p.cpu, who: who ? `${who.name}（${who.cpu}%）` : '—' }; }
  });
  return Response.json({ rangeKey, mode, bucketLabel, rawAvailable, ncpu, memTotalMb, points, peak });
}

// Raw per-scan series from host_proc (mode=raw, ≤24h).
async function rawSeries(host: string, rangeKey: string, mins: number): Promise<Response> {
  const times = await q<{ t: Date }>(`SELECT DISTINCT scanned_at t FROM host_proc WHERE host_id=$1 AND scanned_at > now() - ($2 || ' minutes')::interval ORDER BY t`, [host, String(mins)]);
  const scanTs = times.map((x) => x.t);
  if (!scanTs.length) return respond(rangeKey, 'raw', '毎分', true, [], 0, 0);
  const idx = new Map(scanTs.map((t, i) => [+new Date(t), i]));
  const points: Pt[] = scanTs.map((t) => ({ hour: new Date(t).toISOString(), scannedAt: new Date(t).toISOString(), label: hm(new Date(t)), cpu: 0, procs: 0, rssMb: 0, memUsedMb: 0, swapUsedMb: 0, top: [] }));
  for (const r of await q<{ scanned_at: Date; c: number; n: string; rss: string }>(`SELECT scanned_at, sum(cpu) c, count(*) n, sum(rss_kb) rss FROM host_proc WHERE host_id=$1 AND scanned_at = ANY($2::timestamptz[]) GROUP BY scanned_at`, [host, scanTs])) {
    const i = idx.get(+new Date(r.scanned_at)); if (i != null) { points[i].cpu = Math.round(Number(r.c)); points[i].procs = Number(r.n); points[i].rssMb = Math.round(Number(r.rss) / 1024); }
  }
  for (const r of await q<{ scanned_at: Date } & TopRaw>(`SELECT scanned_at, pid, usr, cmd, cpu, rss_kb FROM (SELECT *, row_number() OVER (PARTITION BY scanned_at ORDER BY cpu DESC) rn FROM host_proc WHERE host_id=$1 AND scanned_at = ANY($2::timestamptz[])) z WHERE rn <= 8`, [host, scanTs])) {
    const i = idx.get(+new Date(r.scanned_at)); if (i != null) points[i].top.push({ name: base(r.cmd), cpu: Math.round(Number(r.cpu)), rssMb: Math.round(Number(r.rss_kb) / 1024) });
  }
  let ncpu = 0, memTotalMb = 0;
  for (const r of await q<{ scanned_at: Date; mem_used_mb: number; mem_total_mb: number; swap_used_mb: number; ncpu: number }>(`SELECT scanned_at, mem_used_mb, mem_total_mb, swap_used_mb, ncpu FROM host_sys WHERE host_id=$1 AND scanned_at = ANY($2::timestamptz[])`, [host, scanTs])) {
    const i = idx.get(+new Date(r.scanned_at)); if (i == null) continue; points[i].memUsedMb = Number(r.mem_used_mb); points[i].swapUsedMb = Number(r.swap_used_mb); if (r.ncpu) ncpu = r.ncpu; if (r.mem_total_mb) memTotalMb = r.mem_total_mb;
  }
  return respond(rangeKey, 'raw', '毎分', true, points, ncpu, memTotalMb);
}

// Peak-per-bucket series from host_proc (mode=peak, ≤24h). Bucket auto-sized so ~200 points; the peak scan
// of each bucket carries its own top-8 offenders.
async function bucketedPeak(host: string, rangeKey: string, mins: number): Promise<Response> {
  const bsec = Math.max(60, Math.round((mins * 60) / 200 / 60) * 60); // snap to whole minutes, ≥60s
  const rows = await q<{ scanned_at: Date; cpu_total: number; procs: number; rss_total: string; top: TopRaw[]; mem_used_mb: number; mem_total_mb: number; swap_used_mb: number; ncpu: number }>(
    `WITH scan_tot AS (
       SELECT scanned_at, to_timestamp(floor(extract(epoch FROM scanned_at) / ${bsec}) * ${bsec}) AS bkt,
              sum(cpu)::int cpu_total, count(*)::int procs, sum(rss_kb)::bigint rss_total
       FROM host_proc WHERE host_id=$1 AND scanned_at > now() - ($2 || ' minutes')::interval GROUP BY scanned_at),
     peak AS (SELECT DISTINCT ON (bkt) bkt, scanned_at, cpu_total, procs, rss_total FROM scan_tot ORDER BY bkt, cpu_total DESC, scanned_at DESC)
     SELECT p.scanned_at, p.cpu_total, p.procs, p.rss_total,
            COALESCE((SELECT jsonb_agg(t) FROM (SELECT pid, usr, cmd, round(cpu::numeric,1) cpu, rss_kb FROM host_proc hp WHERE hp.host_id=$1 AND hp.scanned_at=p.scanned_at ORDER BY cpu DESC LIMIT 8) t), '[]'::jsonb) AS top,
            COALESCE(s.mem_used_mb,0) mem_used_mb, COALESCE(s.mem_total_mb,0) mem_total_mb, COALESCE(s.swap_used_mb,0) swap_used_mb, COALESCE(s.ncpu,0) ncpu
     FROM peak p LEFT JOIN host_sys s ON s.host_id=$1 AND s.scanned_at=p.scanned_at ORDER BY p.bkt`, [host, String(mins)]);
  let ncpu = 0, memTotalMb = 0;
  const points: Pt[] = rows.map((r) => { if (r.ncpu) ncpu = r.ncpu; if (r.mem_total_mb) memTotalMb = r.mem_total_mb; return {
    hour: new Date(r.scanned_at).toISOString(), scannedAt: new Date(r.scanned_at).toISOString(), label: hm(new Date(r.scanned_at)),
    cpu: Number(r.cpu_total), procs: Number(r.procs), rssMb: Math.round(Number(r.rss_total) / 1024), memUsedMb: Number(r.mem_used_mb), swapUsedMb: Number(r.swap_used_mb), top: mapTop(r.top),
  }; });
  return respond(rangeKey, 'peak', `${Math.round(bsec / 60)}分ピーク`, true, points, ncpu, memTotalMb);
}

// Peak series from the hourly rollup (7d/30d). Bucketed to bucketHours, taking the busiest hour per bucket.
async function hourlyPeak(host: string, rangeKey: string, days: number, bucketHours: number): Promise<Response> {
  const bsec = bucketHours * 3600;
  const rows = await q<{ scanned_at: Date; cpu_total: number; procs: number; rss_total_kb: string; mem_used_mb: number; mem_total_mb: number; swap_used_mb: number; ncpu: number; top: TopRaw[] }>(
    `SELECT DISTINCT ON (bkt) scanned_at, cpu_total, procs, rss_total_kb, mem_used_mb, mem_total_mb, swap_used_mb, ncpu, top
     FROM (SELECT *, to_timestamp(floor(extract(epoch FROM hour) / ${bsec}) * ${bsec}) AS bkt FROM host_proc_peak WHERE host_id=$1 AND hour > now() - ($2 || ' days')::interval) z
     ORDER BY bkt, cpu_total DESC, hour DESC`, [host, String(days)]);
  const sorted = [...rows].sort((a, b) => +new Date(a.scanned_at) - +new Date(b.scanned_at));
  let ncpu = 0, memTotalMb = 0;
  const points: Pt[] = sorted.map((r) => { if (r.ncpu) ncpu = r.ncpu; if (r.mem_total_mb) memTotalMb = r.mem_total_mb; return {
    hour: new Date(r.scanned_at).toISOString(), scannedAt: new Date(r.scanned_at).toISOString(), label: mdhm(new Date(r.scanned_at)),
    cpu: Number(r.cpu_total), procs: Number(r.procs), rssMb: Math.round(Number(r.rss_total_kb) / 1024), memUsedMb: Number(r.mem_used_mb), swapUsedMb: Number(r.swap_used_mb), top: mapTop(r.top),
  }; });
  return respond(rangeKey, 'peak', bucketHours === 1 ? '1時間ピーク' : `${bucketHours}時間ピーク`, false, points, ncpu, memTotalMb);
}

export async function GET(req: Request) {
  if (!(await currentUser())) return Response.json({ error: 'unauthorized' }, { status: 401 });
  const url = new URL(req.url);
  const host = url.searchParams.get('host') ?? '';
  if (!/^[0-9a-f-]{36}$/.test(host)) return Response.json({ error: 'bad host' }, { status: 400 });
  const rangeKey = url.searchParams.get('range') ?? '7d';
  const mode = url.searchParams.get('mode') === 'raw' ? 'raw' : 'peak';
  if (FINE_MIN[rangeKey]) return mode === 'raw' ? rawSeries(host, rangeKey, FINE_MIN[rangeKey]) : bucketedPeak(host, rangeKey, FINE_MIN[rangeKey]);
  const lg = LONG[rangeKey] ?? LONG['7d'];
  return hourlyPeak(host, rangeKey in LONG ? rangeKey : '7d', lg.days, lg.bucketHours);
}
