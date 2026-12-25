import { currentUser } from '@/lib/auth';
import { q } from '@/lib/db';

// "What happened at this moment": the breakdown for one peak point. If the full per-process detail for that
// scan is still within the retained window (host_proc), use it (up to 12 offenders); otherwise fall back to
// the stored top offenders in the hourly rollup (host_proc_peak.top). Always add the lifecycle events
// (started/ended) and process alerts that fall inside that hour, so a spike reads as "process X ran, started
// at HH:MM, raised alert Y".
export async function GET(req: Request) {
  if (!(await currentUser())) return Response.json({ error: 'unauthorized' }, { status: 401 });
  const url = new URL(req.url);
  const host = url.searchParams.get('host') ?? '';
  const t = url.searchParams.get('t') ?? '';
  if (!/^[0-9a-f-]{36}$/.test(host)) return Response.json({ error: 'bad host' }, { status: 400 });
  const at = new Date(t);
  if (isNaN(+at)) return Response.json({ error: 'bad t' }, { status: 400 });
  const iso = at.toISOString();

  // Full detail still available for this exact scan?
  const detailRows = await q<{ pid: number; usr: string; cpu: number; rss_kb: string; cmd: string }>(
    'SELECT pid, usr, cpu, rss_kb, cmd FROM host_proc WHERE host_id=$1 AND scanned_at=$2 ORDER BY cpu DESC LIMIT 12', [host, iso]);
  const detail = detailRows.length > 0;
  let top: { pid: number; usr: string; cmd: string; cpu: number; rssMb: number }[];
  let cpuTotal = 0, procs = 0, ncpu = 0;

  if (detail) {
    const agg = (await q<{ c: number; n: string }>('SELECT sum(cpu) c, count(*) n FROM host_proc WHERE host_id=$1 AND scanned_at=$2', [host, iso]))[0];
    cpuTotal = Math.round(Number(agg?.c ?? 0)); procs = Number(agg?.n ?? 0);
    ncpu = Number((await q<{ ncpu: number }>('SELECT ncpu FROM host_sys WHERE host_id=$1 AND scanned_at=$2', [host, iso]))[0]?.ncpu ?? 0);
    top = detailRows.map((p) => ({ pid: p.pid, usr: p.usr, cmd: p.cmd, cpu: Math.round(Number(p.cpu)), rssMb: Math.round(Number(p.rss_kb) / 1024) }));
  } else {
    const pk = (await q<{ cpu_total: number; ncpu: number; procs: number; top: { pid: number; usr: string; cmd: string; cpu: number; rss_kb: number }[] }>(
      'SELECT cpu_total, ncpu, procs, top FROM host_proc_peak WHERE host_id=$1 AND scanned_at=$2', [host, iso]))[0];
    if (!pk) return Response.json({ when: iso, detail: false, cpuTotal: 0, ncpu: 0, procs: 0, top: [], events: [], alerts: [] });
    cpuTotal = Number(pk.cpu_total); procs = Number(pk.procs); ncpu = Number(pk.ncpu);
    top = (pk.top ?? []).map((p) => ({ pid: p.pid, usr: p.usr, cmd: p.cmd, cpu: Math.round(Number(p.cpu)), rssMb: Math.round(Number(p.rss_kb) / 1024) }));
  }

  // Hour window [hour, hour+1h) for correlating events/alerts. The raw lifecycle has hundreds of ephemeral
  // starts per hour (kernel threads, per-connection DB backends, short-lived pollers) — pure noise for "what
  // happened". We surface only NOTABLE processes: not a kernel thread / known ephemeral, and that lived at
  // least ~2 minutes. The rest are summed into noiseCount so the panel stays short. Generic/portable.
  const hour = new Date(at); hour.setMinutes(0, 0, 0);
  const hourEnd = new Date(hour.getTime() + 3600_000);
  const h0 = hour.toISOString(), h1 = hourEnd.toISOString();
  const NOTABLE = `cmd NOT LIKE '[%'
      AND cmd NOT LIKE 'systemd-userwork%'
      AND cmd NOT LIKE 'postgres: % idle%' AND cmd NOT LIKE 'postgres: % authentication%' AND cmd NOT LIKE 'postgres: % startup%'
      AND COALESCE(ended_at, now()) - started_at >= interval '2 minutes'`;
  const inWindow = `((started_at >= $2 AND started_at < $3) OR (ended_at >= $2 AND ended_at < $3))`;
  const ev = await q<{ pid: number; usr: string; cmd: string; started_at: Date; ended_at: Date | null; dur: number }>(
    `SELECT pid, usr, cmd, started_at, ended_at, EXTRACT(EPOCH FROM (COALESCE(ended_at, now()) - started_at))::int AS dur
     FROM host_proc_event WHERE host_id=$1 AND ${inWindow} AND ${NOTABLE}
     ORDER BY GREATEST(started_at, COALESCE(ended_at, started_at)) DESC LIMIT 8`, [host, h0, h1]);
  const events = ev.map((e) => {
    const started = new Date(e.started_at) >= hour && new Date(e.started_at) < hourEnd;
    return {
      kind: started ? 'start' : 'end',
      name: (e.cmd || '').split(' ')[0].split('/').pop() || String(e.pid),
      cmd: e.cmd, usr: e.usr, durSec: Number(e.dur) || 0, running: !e.ended_at,
      at: new Date(started ? e.started_at : (e.ended_at ?? e.started_at)).toISOString(),
    };
  });
  // Total events in the window (so the panel can say "+N more" honestly, covering both the notable rows
  // beyond the shown few and the ephemeral noise).
  const windowTotal = Number((await q<{ n: string }>(`SELECT count(*) n FROM host_proc_event WHERE host_id=$1 AND ${inWindow}`, [host, h0, h1]))[0]?.n ?? 0);
  const al = await q<{ severity: string; title: string }>(
    `SELECT severity, title FROM alerts WHERE host_id=$1 AND kind='proc' AND created_at >= $2 AND created_at < $3 ORDER BY created_at DESC LIMIT 10`,
    [host, h0, h1]);

  return Response.json({ when: iso, detail, cpuTotal, ncpu, procs, top, events, windowTotal, alerts: al });
}
