import { currentUser } from '@/lib/auth';
import { q } from '@/lib/db';

// Long-term process load trend for one host, from the hourly host_proc_peak rollup (the busiest scan per
// hour + its offenders). Returns a per-point series with the top offenders so the client can draw a stacked
// CPU/memory chart and surface the peak. Short ranges stay hourly; long ranges bucket to the busiest hour
// per day to keep the payload small.
const RANGES: Record<string, { days: number; daily: boolean }> = {
  '24h': { days: 1, daily: false },
  '7d': { days: 7, daily: false },
  '30d': { days: 30, daily: false },
  '90d': { days: 90, daily: true },
  '1y': { days: 400, daily: true },
};

const base = (cmd: string): string => (cmd.split(' ')[0].split('/').pop() || cmd).slice(0, 24);

export async function GET(req: Request) {
  if (!(await currentUser())) return Response.json({ error: 'unauthorized' }, { status: 401 });
  const url = new URL(req.url);
  const host = url.searchParams.get('host') ?? '';
  if (!/^[0-9a-f-]{36}$/.test(host)) return Response.json({ error: 'bad host' }, { status: 400 });
  const r = RANGES[url.searchParams.get('range') ?? '7d'] ?? RANGES['7d'];

  // Hourly rows within the window. For daily ranges, collapse to the busiest hour of each day client-side-free
  // via DISTINCT ON (day, max cpu).
  type Row = { hour: Date; scanned_at: Date; cpu_total: number; ncpu: number; procs: number; rss_total_kb: string; mem_used_mb: number; mem_total_mb: number; swap_used_mb: number; top: { pid: number; usr: string; cmd: string; cpu: number; rss_kb: number }[] };
  const rows = r.daily
    ? await q<Row>(
        `SELECT DISTINCT ON (date_trunc('day', hour)) hour, scanned_at, cpu_total, ncpu, procs, rss_total_kb, mem_used_mb, mem_total_mb, swap_used_mb, top
         FROM host_proc_peak WHERE host_id=$1 AND hour > now() - ($2 || ' days')::interval
         ORDER BY date_trunc('day', hour), cpu_total DESC, hour DESC`, [host, String(r.days)])
    : await q<Row>(
        `SELECT hour, scanned_at, cpu_total, ncpu, procs, rss_total_kb, mem_used_mb, mem_total_mb, swap_used_mb, top
         FROM host_proc_peak WHERE host_id=$1 AND hour > now() - ($2 || ' days')::interval
         ORDER BY hour`, [host, String(r.days)]);
  const sorted = [...rows].sort((a, b) => +new Date(a.hour) - +new Date(b.hour));

  const fmt = (d: Date) => {
    const p = (n: number) => String(n).padStart(2, '0');
    const dt = new Date(d);
    return r.daily ? `${p(dt.getMonth() + 1)}-${p(dt.getDate())}` : `${p(dt.getMonth() + 1)}-${p(dt.getDate())} ${p(dt.getHours())}:${p(dt.getMinutes())}`;
  };

  let ncpu = 0, memTotalMb = 0;
  const points = sorted.map((row) => {
    if (row.ncpu) ncpu = row.ncpu;
    if (row.mem_total_mb) memTotalMb = row.mem_total_mb;
    const top = (row.top ?? []).map((t) => ({ name: base(t.cmd), cpu: Math.round(Number(t.cpu)), rssMb: Math.round(Number(t.rss_kb) / 1024) }));
    return {
      hour: new Date(row.hour).toISOString(),
      scannedAt: new Date(row.scanned_at).toISOString(),
      label: fmt(row.hour),
      cpu: Number(row.cpu_total),
      procs: Number(row.procs),
      rssMb: Math.round(Number(row.rss_total_kb) / 1024),
      memUsedMb: Number(row.mem_used_mb),
      swapUsedMb: Number(row.swap_used_mb),
      top,
    };
  });

  // Peak = the busiest point in the window.
  let peak: { index: number; label: string; scannedAt: string; cpu: number; who: string } | null = null;
  points.forEach((p, i) => {
    if (!peak || p.cpu > peak.cpu) {
      const who = p.top.slice().sort((a, b) => b.cpu - a.cpu)[0];
      peak = { index: i, label: p.label, scannedAt: p.scannedAt, cpu: p.cpu, who: who ? `${who.name}（${who.cpu}%）` : '—' };
    }
  });

  return Response.json({ range: url.searchParams.get('range') ?? '7d', daily: r.daily, ncpu, memTotalMb, points, peak });
}
