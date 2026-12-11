import { AssetTabs } from '@/components/AssetTabs';
import { HostSubTabs } from '@/components/HostSubTabs';
import { Card } from '@/components/ui';
import { Masked } from '@/components/Mask';
import { StorageGraph, type StorageMount } from '@/components/StorageGraph';
import { q } from '@/lib/db';
import { getPolicy } from '@/lib/settings';

// 資産 ▸ ストレージ: per-host mounted-filesystem usage from host_disk (latest) + disk_daily (trend). A host
// is chosen with the shared third-level host switcher (?host=); with none chosen, a fleet overview lists
// every host by its most-used filesystem so the tightest storage jumps out. Collected by the agent (df,
// v0.1.23+) and by pull-SSH hosts.
export const dynamic = 'force-dynamic';

// Least-squares slope of used space over time → a plain-language fill-up projection.
function projection(series: { off: number; usedKb: number }[], totalKb: number, latestUsedKb: number, latestPct: number): string {
  if (series.length < 3) return '推移を蓄積中です（満杯予測には数日分のデータが必要です）。';
  const n = series.length;
  let sx = 0, sy = 0, sxx = 0, sxy = 0;
  for (const p of series) { sx += p.off; sy += p.usedKb; sxx += p.off * p.off; sxy += p.off * p.usedKb; }
  const denom = n * sxx - sx * sx;
  if (denom === 0) return '増加傾向は見られません。';
  const perDay = (n * sxy - sx * sy) / denom; // KB/day
  if (perDay <= 0 || latestPct < 1) return '増加傾向は見られません（当面は逼迫しません）。';
  const remain = totalKb - latestUsedKb;
  if (remain <= 0) return 'すでに満杯に近い状態です。至急、空き容量の確保を。';
  const days = remain / perDay;
  if (days > 3650) return '増加はごくわずかで、当面は逼迫しません。';
  if (days < 1) return '⚠ まもなく満杯になる可能性があります（1日以内）。';
  return `この増加ペースだと、約 ${Math.round(days)} 日で満杯になる見込みです。`;
}

const iso = (d: Date) => new Date(d).toISOString().slice(0, 10);

export default async function StoragePage({ searchParams }: { searchParams: Promise<Record<string, string | undefined>> }) {
  const sp = await searchParams;
  const hostOk = sp.host && /^[0-9a-f-]{36}$/.test(sp.host) ? sp.host : undefined;
  const hosts = await q<{ id: string; name: string; kind: string }>('SELECT id, name, kind FROM hosts WHERE NOT disabled ORDER BY name');
  const threshold = Math.min(99, Math.max(50, (await getPolicy()).diskUsageAlertPercent || 90));

  return (
    <>
      <AssetTabs />
      <div className="my-3"><HostSubTabs hosts={hosts} /></div>
      {hostOk ? await HostView(hostOk, threshold) : await FleetView(threshold)}
    </>
  );
}

async function HostView(hostId: string, threshold: number) {
  const latest = await q<{ mount: string; fstype: string; total_kb: string; used_kb: string; avail_kb: string; scanned_at: Date }>(
    'SELECT mount, fstype, total_kb, used_kb, avail_kb, scanned_at FROM host_disk WHERE host_id=$1 ORDER BY total_kb DESC', [hostId]);
  const daily = await q<{ day: Date; mount: string; total_kb: string; used_kb: string }>(
    "SELECT day, mount, total_kb, used_kb FROM disk_daily WHERE host_id=$1 AND day >= now()::date - 90 ORDER BY mount, day", [hostId]);

  const seriesByMount = new Map<string, { day: string; off: number; usedKb: number; totalKb: number; pct: number }[]>();
  let base: number | null = null;
  for (const r of daily) {
    const dayStr = iso(r.day);
    const off = Math.round(new Date(dayStr + 'T00:00:00Z').getTime() / 86400_000);
    if (base === null) base = off;
    const total = Number(r.total_kb), used = Number(r.used_kb);
    const pct = total > 0 ? Math.round((used * 100) / total) : 0;
    const arr = seriesByMount.get(r.mount) ?? [];
    arr.push({ day: dayStr, off, usedKb: used, totalKb: total, pct });
    seriesByMount.set(r.mount, arr);
  }

  const mounts: StorageMount[] = latest.map((m) => {
    const total = Number(m.total_kb), used = Number(m.used_kb);
    const usedPct = total > 0 ? Math.round((used * 100) / total) : 0;
    const s = seriesByMount.get(m.mount) ?? [];
    const first = s.length ? s[0].off : 0;
    const proj = projection(s.map((p) => ({ off: p.off - first, usedKb: p.usedKb })), total, used, usedPct);
    return {
      mount: m.mount, fstype: m.fstype, usedKb: used, totalKb: total, availKb: Number(m.avail_kb), usedPct,
      projection: proj, series: s.map((p) => ({ day: p.day, pct: p.pct })),
    };
  });
  const scannedAt = latest[0]?.scanned_at ? new Date(latest[0].scanned_at).toISOString() : null;
  const name = (await q<{ name: string }>('SELECT name FROM hosts WHERE id=$1', [hostId]))[0]?.name ?? '';

  return (
    <Card title="ストレージ">
      <p className="mb-3 text-sm">対象ホスト：<span className="font-medium"><Masked kind="host">{name}</Masked></span></p>
      <p className="mb-3 text-xs text-muted">マウント別の使用率（🔴≥{threshold}%＝逼迫・アラート／🟡≥{Math.max(1, threshold - 20)}%／🟢それ未満）と、日次の推移・満杯予測です。約1日ごとに更新します。</p>
      <StorageGraph mounts={mounts} scannedAt={scannedAt} threshold={threshold} />
    </Card>
  );
}

async function FleetView(threshold: number) {
  const red = threshold, amber = Math.max(1, threshold - 20);
  const rows = await q<{ host_id: string; name: string; mount: string; total_kb: string; used_kb: string }>(
    `SELECT hd.host_id, h.name, hd.mount, hd.total_kb, hd.used_kb
       FROM host_disk hd JOIN hosts h ON h.id=hd.host_id
      WHERE NOT h.disabled AND hd.total_kb > 0`);
  // Worst (highest-used%) filesystem per host.
  const worst = new Map<string, { name: string; mount: string; pct: number; usedKb: number; totalKb: number }>();
  for (const r of rows) {
    const total = Number(r.total_kb), used = Number(r.used_kb);
    const pct = total > 0 ? Math.round((used * 100) / total) : 0;
    const cur = worst.get(r.host_id);
    if (!cur || pct > cur.pct) worst.set(r.host_id, { name: r.name, mount: r.mount, pct, usedKb: used, totalKb: total });
  }
  const list = [...worst.entries()].map(([id, v]) => ({ id, ...v })).sort((a, b) => b.pct - a.pct);
  const GB = (kb: number) => { const g = kb / 1024 / 1024; return g >= 10 ? `${Math.round(g)}GB` : `${g.toFixed(1)}GB`; };
  const tone = (p: number) => (p >= red ? 'bg-red-500' : p >= amber ? 'bg-amber-500' : 'bg-emerald-500');
  const tcol = (p: number) => (p >= red ? 'text-red-600 dark:text-red-400' : p >= amber ? 'text-amber-600 dark:text-amber-400' : 'text-emerald-600 dark:text-emerald-400');

  return (
    <Card title="ストレージ（全ホスト）">
      {list.length === 0
        ? <p className="text-sm text-muted">ストレージ情報はまだありません。エージェント（v0.1.23 以降）／プル型ホストの次回収集で表示されます（約1日ごと）。上の「ホスト」からホストを選ぶと、そのホストの詳細（マウント別の推移・満杯予測）が見られます。</p>
        : (<>
            <p className="mb-3 text-xs text-muted">各ホストの最も逼迫しているファイルシステムです。使用率の高い順。ホスト名を押すと詳細（マウント別の推移・満杯予測）に移動します。</p>
            <ul className="divide-y divide-line">
              {list.map((h) => (
                <li key={h.id} className="py-2.5">
                  <a href={`/storage?host=${h.id}`} className="block hover:opacity-80">
                    <div className="mb-1 flex flex-wrap items-baseline gap-x-2">
                      <span className="font-medium"><Masked kind="host">{h.name}</Masked></span>
                      <span className="font-mono text-xs text-muted">{h.mount}</span>
                      <span className={`ml-auto text-sm font-semibold tabular-nums ${tcol(h.pct)}`}>{h.pct}%</span>
                    </div>
                    <div className="h-2.5 w-full overflow-hidden rounded-full bg-line/60">
                      <div className={`h-full ${tone(h.pct)}`} style={{ width: `${Math.max(1, Math.min(100, h.pct))}%` }} />
                    </div>
                    <div className="mt-0.5 text-xs text-muted">使用 {GB(h.usedKb)} / 全体 {GB(h.totalKb)}</div>
                  </a>
                </li>
              ))}
            </ul>
          </>)}
    </Card>
  );
}
