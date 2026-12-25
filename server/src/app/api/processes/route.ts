import { currentUser } from '@/lib/auth';
import { q } from '@/lib/db';

// Process dashboard data for one host: the latest ps snapshot, a recent time series (per-scan total CPU,
// stacked memory by the top processes + "other"), and each top PID's CPU/RSS series — all from host_proc.
export async function GET(req: Request) {
  if (!(await currentUser())) return Response.json({ error: 'unauthorized' }, { status: 401 });
  const sp = new URL(req.url).searchParams;
  const host = sp.get('host') ?? '';
  if (!/^[0-9a-f-]{36}$/.test(host)) return Response.json({ error: 'bad host' }, { status: 400 });

  // On-demand CPU/RSS trend for one PID across the recent detail window (used by the ps-inventory row
  // expander, so any process — not just the top few — can show its own short trend).
  const pidParam = sp.get('pid');
  if (pidParam != null && /^\d+$/.test(pidParam)) {
    const pid = Number(pidParam);
    const times = await q<{ t: Date }>('SELECT DISTINCT scanned_at t FROM host_proc WHERE host_id=$1 ORDER BY scanned_at DESC LIMIT 48', [host]);
    const scanTs = times.map((r) => r.t).reverse();
    if (!scanTs.length) return Response.json({ scans: [], cpu: [], rss: [], name: '' });
    const idx = new Map(scanTs.map((t, i) => [+t, i]));
    const fmtL = (d: Date) => { const p = (n: number) => String(n).padStart(2, '0'); const x = new Date(d); return `${p(x.getMonth() + 1)}-${p(x.getDate())} ${p(x.getHours())}:${p(x.getMinutes())}`; };
    const cpu = scanTs.map(() => 0); const rss = scanTs.map(() => 0); let name = '';
    for (const r of await q<{ scanned_at: Date; cpu: number; rss_kb: string; cmd: string }>(
      'SELECT scanned_at, cpu, rss_kb, cmd FROM host_proc WHERE host_id=$1 AND pid=$2 AND scanned_at = ANY($3::timestamptz[])', [host, pid, scanTs])) {
      const i = idx.get(+r.scanned_at); if (i == null) continue;
      cpu[i] = Math.round(Number(r.cpu) * 10) / 10; rss[i] = Math.round(Number(r.rss_kb) / 1024); if (r.cmd) name = r.cmd;
    }
    return Response.json({ scans: scanTs.map(fmtL), cpu, rss, name });
  }

  const scanRows = await q<{ s: string }>(
    `SELECT DISTINCT to_char(scanned_at,'MM-DD HH24:MI') s, scanned_at FROM host_proc WHERE host_id=$1 ORDER BY scanned_at DESC LIMIT 12`, [host]);
  const times = await q<{ t: Date }>('SELECT DISTINCT scanned_at t FROM host_proc WHERE host_id=$1 ORDER BY scanned_at DESC LIMIT 12', [host]);
  const scanTs = times.map((r) => r.t).reverse();
  if (!scanTs.length) return Response.json({ scans: [], ps: [], memStack: [], cpuTotal: [], memUsed: [], swapUsed: [], sys: null, pids: [], summary: null });
  const labels = scanRows.map((r) => r.s).reverse();
  const latest = scanTs[scanTs.length - 1];

  const ps = await q<{ usr: string; pid: number; cpu: number; rss_kb: string; stat: string; exe: string | null; deleted: boolean; cmd: string }>(
    `SELECT usr, pid, cpu, rss_kb, stat, exe, deleted, cmd FROM host_proc WHERE host_id=$1 AND scanned_at=$2 ORDER BY rss_kb DESC LIMIT 100`, [host, latest]);

  const summary = (await q<{ procs: string; users: string; maxcpu: number; maxrss: string }>(
    `SELECT count(*) procs, count(distinct usr) users, max(cpu) maxcpu, max(rss_kb) maxrss FROM host_proc WHERE host_id=$1 AND scanned_at=$2`, [host, latest]))[0];

  const topPids = ps.slice(0, 6).map((p) => p.pid);
  const idx = new Map(scanTs.map((t, i) => [+t, i]));
  const blank = () => scanTs.map(() => 0);

  // per-top-pid CPU/RSS series
  const pidSeries: Record<number, { pid: number; name: string; cpu: number[]; rss: number[] }> = {};
  for (const p of ps.slice(0, 6)) pidSeries[p.pid] = { pid: p.pid, name: (p.cmd.split(' ')[0].split('/').pop() || p.cmd).slice(0, 30), cpu: blank(), rss: blank() };
  if (topPids.length) {
    const sr = await q<{ pid: number; scanned_at: Date; cpu: number; rss_kb: string }>(
      `SELECT pid, scanned_at, cpu, rss_kb FROM host_proc WHERE host_id=$1 AND pid = ANY($2::int[]) AND scanned_at = ANY($3::timestamptz[])`,
      [host, topPids, scanTs]);
    for (const r of sr) { const i = idx.get(+r.scanned_at); const s = pidSeries[r.pid]; if (i != null && s) { s.cpu[i] = Number(r.cpu); s.rss[i] = Math.round(Number(r.rss_kb) / 1024); } }
  }

  // stacked memory: each top pid's RSS series (MB) + "other" = total - top, per scan
  const totalByScan = blank(); const topByScan = blank();
  for (const r of await q<{ scanned_at: Date; rss: string }>(`SELECT scanned_at, sum(rss_kb) rss FROM host_proc WHERE host_id=$1 AND scanned_at=ANY($2::timestamptz[]) GROUP BY scanned_at`, [host, scanTs])) {
    const i = idx.get(+r.scanned_at); if (i != null) totalByScan[i] = Math.round(Number(r.rss) / 1024);
  }
  const memStack = Object.values(pidSeries).map((s) => ({ name: `${s.name} ${s.pid}`, rss: s.rss }));
  scanTs.forEach((_, i) => { topByScan[i] = memStack.reduce((a, s) => a + s.rss[i], 0); });
  const other = scanTs.map((_, i) => Math.max(0, totalByScan[i] - topByScan[i]));
  memStack.push({ name: 'その他', rss: other });

  const cpuTotal = blank();
  for (const r of await q<{ scanned_at: Date; c: number }>(`SELECT scanned_at, sum(cpu) c FROM host_proc WHERE host_id=$1 AND scanned_at=ANY($2::timestamptz[]) GROUP BY scanned_at`, [host, scanTs])) {
    const i = idx.get(+r.scanned_at); if (i != null) cpuTotal[i] = Math.round(Number(r.c));
  }

  // System resource series (RAM/swap used per scan) + latest capacities for the MAX lines. Present only
  // for hosts whose agent reports sys metrics (agent ≥ 0.1.17); older/unsupported hosts return sys=null.
  const memUsed = blank(); const swapUsed = blank();
  const sysRows = await q<{ scanned_at: Date; mem_total_mb: number; mem_used_mb: number; swap_total_mb: number; swap_used_mb: number; ncpu: number }>(
    'SELECT scanned_at, mem_total_mb, mem_used_mb, swap_total_mb, swap_used_mb, ncpu FROM host_sys WHERE host_id=$1 AND scanned_at=ANY($2::timestamptz[]) ORDER BY scanned_at', [host, scanTs]);
  let sysCap: { memTotalMb: number; swapTotalMb: number; ncpu: number } | null = null;
  for (const r of sysRows) {
    const i = idx.get(+r.scanned_at); if (i == null) continue;
    memUsed[i] = r.mem_used_mb; swapUsed[i] = r.swap_used_mb;
    sysCap = { memTotalMb: r.mem_total_mb, swapTotalMb: r.swap_total_mb, ncpu: r.ncpu }; // last wins = latest
  }

  const suspicious = await q<{ severity: string; title: string; detail: string }>(
    "SELECT severity, title, detail FROM alerts WHERE host_id=$1 AND kind='proc' AND status='open' ORDER BY created_at DESC LIMIT 20", [host]);

  return Response.json({
    scans: labels,
    summary: summary ? { procs: Number(summary.procs), users: Number(summary.users), maxCpu: Number(summary.maxcpu), maxRssMb: Math.round(Number(summary.maxrss) / 1024) } : null,
    ps: ps.map((p) => ({ usr: p.usr, pid: p.pid, cpu: p.cpu, rssMb: Math.round(Number(p.rss_kb) / 1024), stat: p.stat, exe: p.exe, deleted: p.deleted, cmd: p.cmd })),
    memStack, cpuTotal,
    memUsed, swapUsed, sys: sysCap,
    pids: Object.values(pidSeries),
    suspicious,
  });
}
