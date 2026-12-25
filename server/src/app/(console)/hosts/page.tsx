import Link from 'next/link';
import { Breadcrumbs, CRUMB } from '@/components/Breadcrumbs';
import { AssetTabs } from '@/components/AssetTabs';
import { FleetOps } from '@/components/FleetOps';
import { FleetOverview, type FleetHost } from '@/components/FleetOverview';
import { q } from '@/lib/db';

// 資産 ▸ ホスト: fleet resource overview. One row per host with CPU / memory / storage time-series graphs
// (資源の推移が一目で分かる俯瞰). Data from host_sys (memory + ncpu), host_proc (CPU = summed per-process
// %CPU ÷ cores), and disk_daily / host_disk (storage %). The per-host vulnerability tree moved to 脅威 (/findings).
export const dynamic = 'force-dynamic';
const N = 30;

export default async function HostsPage() {
  const hosts = await q<{ id: string; name: string; kind: string; ws_seen_at: Date | null }>(
    'SELECT id, name, kind, ws_seen_at FROM hosts WHERE NOT disabled ORDER BY name');

  // memory + ncpu: last N host_sys snapshots per host (oldest→newest after the map below)
  const sys = await q<{ host_id: string; mem_total_mb: number; mem_used_mb: number; ncpu: number }>(
    `SELECT host_id, mem_total_mb, mem_used_mb, ncpu FROM (
       SELECT *, row_number() OVER (PARTITION BY host_id ORDER BY scanned_at DESC) rn FROM host_sys
     ) t WHERE rn <= ${N} ORDER BY host_id, scanned_at`);
  // CPU: summed per-process %CPU per snapshot (÷ cores below), last N snapshots per host
  const cpu = await q<{ host_id: string; cpu_sum: number }>(
    `WITH s AS (SELECT host_id, scanned_at, sum(cpu) AS cpu_sum FROM host_proc GROUP BY host_id, scanned_at),
          r AS (SELECT *, row_number() OVER (PARTITION BY host_id ORDER BY scanned_at DESC) rn FROM s)
     SELECT host_id, cpu_sum FROM r WHERE rn <= ${N} ORDER BY host_id, scanned_at`);
  // storage: worst-mount used% per day, last N days
  const sto = await q<{ host_id: string; pct: number }>(
    `WITH d AS (SELECT host_id, day, max(CASE WHEN total_kb>0 THEN used_kb::float/total_kb ELSE 0 END)*100 AS pct FROM disk_daily GROUP BY host_id, day),
          r AS (SELECT *, row_number() OVER (PARTITION BY host_id ORDER BY day DESC) rn FROM d)
     SELECT host_id, pct FROM r WHERE rn <= ${N} ORDER BY host_id, day`);
  // current storage (fresher than today's daily row) → used as the latest point
  const curSto = await q<{ host_id: string; pct: number }>(
    'SELECT host_id, max(CASE WHEN total_kb>0 THEN used_kb::float/total_kb ELSE 0 END)*100 AS pct FROM host_disk GROUP BY host_id');

  const memBy = new Map<string, number[]>(); const ncpuBy = new Map<string, number>();
  for (const r of sys) {
    const pct = r.mem_total_mb > 0 ? Math.round((r.mem_used_mb * 100) / r.mem_total_mb) : 0;
    memBy.set(r.host_id, [...(memBy.get(r.host_id) ?? []), pct]);
    if (r.ncpu > 0) ncpuBy.set(r.host_id, r.ncpu); // last wins = latest ncpu
  }
  const cpuSumBy = new Map<string, number[]>();
  for (const r of cpu) cpuSumBy.set(r.host_id, [...(cpuSumBy.get(r.host_id) ?? []), Number(r.cpu_sum)]);
  const stoBy = new Map<string, number[]>();
  for (const r of sto) stoBy.set(r.host_id, [...(stoBy.get(r.host_id) ?? []), Math.round(Number(r.pct))]);
  const curStoBy = new Map(curSto.map((r) => [r.host_id, Math.round(Number(r.pct))]));
  const clamp = (v: number) => Math.max(0, Math.min(100, v));

  const fleet: FleetHost[] = hosts.map((h) => {
    // CPU% needs the core count to normalise summed per-process %CPU. Without host_sys (e.g. a FreeBSD pull
    // host with no /proc/meminfo) we don't know the cores, so show no CPU rather than a misleading number.
    const ncpu = ncpuBy.get(h.id);
    const cpuArr = ncpu ? (cpuSumBy.get(h.id) ?? []).map((s) => clamp(Math.round(s / ncpu))) : [];
    const stoArr = [...(stoBy.get(h.id) ?? [])];
    const cur = curStoBy.get(h.id);
    if (cur != null) { if (stoArr.length) stoArr[stoArr.length - 1] = cur; else stoArr.push(cur); }
    return {
      id: h.id, name: h.name, kind: h.kind,
      online: !!h.ws_seen_at && Date.now() - new Date(h.ws_seen_at).getTime() < 75_000,
      cpu: cpuArr, mem: memBy.get(h.id) ?? [], sto: stoArr,
    };
  });

  return (
    <>
      <AssetTabs />
      <Breadcrumbs items={[CRUMB.home, { label: '資産' }]} />
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <h1 className="mr-auto text-xl font-semibold">資産：ホスト資源の俯瞰（{hosts.length}台）</h1>
        <FleetOps />
        <Link className="btn-ghost" href="/enroll">エージェント型ホストを追加</Link>
        <Link className="btn-ghost" href="/hosts/pull/new">プル型ホストを追加（SSH）</Link>
      </div>
      <FleetOverview hosts={fleet} />
    </>
  );
}
