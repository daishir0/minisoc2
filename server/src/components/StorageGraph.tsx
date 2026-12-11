'use client';

// 資産 ▸ ストレージ: per-mount usage bars + a daily used-% trend + a fill-up projection, for one host.
// Dependency-free inline SVG. The bar is the at-a-glance signal (green <70%, amber 70–90%, red ≥90%); the
// sparkline shows where it is heading, with 70% / 90% guide lines; the projection turns the slope into
// "about N days until full" so a slow leak is visible before it bites.
export interface StorageMount {
  mount: string;
  fstype: string;
  usedKb: number;
  totalKb: number;
  availKb: number;
  usedPct: number;
  projection: string;
  series: { day: string; pct: number }[];
}

const GB = (kb: number) => kb / 1024 / 1024;
const fmtGB = (kb: number) => {
  const g = GB(kb);
  if (g >= 100) return `${Math.round(g)}GB`;
  if (g >= 10) return `${g.toFixed(1)}GB`;
  if (g >= 1) return `${g.toFixed(1)}GB`;
  return `${Math.round(kb / 1024)}MB`;
};
const toneFor = (pct: number, red: number, amber: number) =>
  pct >= red ? { bar: 'bg-red-500', text: 'text-red-600 dark:text-red-400' }
    : pct >= amber ? { bar: 'bg-amber-500', text: 'text-amber-600 dark:text-amber-400' }
      : { bar: 'bg-emerald-500', text: 'text-emerald-600 dark:text-emerald-400' };

function Spark({ series, red, amber }: { series: { day: string; pct: number }[]; red: number; amber: number }) {
  if (series.length < 2) return <div className="text-[11px] text-muted">推移データはまだ十分にありません（毎日1点ずつ蓄積されます）。</div>;
  const W = 240, H = 44, P = 3;
  const n = series.length;
  const x = (i: number) => P + (i * (W - 2 * P)) / Math.max(1, n - 1);
  const y = (pct: number) => H - P - (Math.max(0, Math.min(100, pct)) / 100) * (H - 2 * P);
  const line = series.map((p, i) => `${x(i).toFixed(1)},${y(p.pct).toFixed(1)}`).join(' ');
  const last = series[n - 1].pct;
  const col = last >= red ? '#ef4444' : last >= amber ? '#f59e0b' : '#10b981';
  const label = (d: string) => { const [, m, dd] = d.split('-'); return `${Number(m)}/${Number(dd)}`; };
  return (
    <div>
      <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" className="h-11 w-full" role="img" aria-label="使用率の推移">
        {/* danger / warning guide lines at the alert threshold and the amber line */}
        <line x1={P} x2={W - P} y1={y(red)} y2={y(red)} stroke="#ef4444" strokeWidth="0.5" strokeDasharray="3 3" opacity="0.6" />
        <line x1={P} x2={W - P} y1={y(amber)} y2={y(amber)} stroke="#f59e0b" strokeWidth="0.5" strokeDasharray="3 3" opacity="0.5" />
        <polyline points={line} fill="none" stroke={col} strokeWidth="1.5" vectorEffect="non-scaling-stroke" />
      </svg>
      <div className="flex justify-between text-[10px] text-muted">
        <span>{label(series[0].day)}</span>
        <span>{red}%／{amber}% ガイド</span>
        <span>{label(series[n - 1].day)}</span>
      </div>
    </div>
  );
}

export function StorageGraph({ mounts, scannedAt, threshold = 90 }: { mounts: StorageMount[]; scannedAt: string | null; threshold?: number }) {
  if (!mounts.length) return <p className="text-sm text-muted">このホストのストレージ情報はまだありません（エージェント v0.1.23 以降の次回収集で表示されます）。</p>;
  const red = threshold, amber = Math.max(1, threshold - 20);
  return (
    <div className="space-y-5">
      {scannedAt && <p className="text-xs text-muted">最終収集：{new Date(scannedAt).toLocaleString('ja-JP')}（{red}% 以上で逼迫アラート）</p>}
      {mounts.map((m) => {
        const t = toneFor(m.usedPct, red, amber);
        return (
          <div key={m.mount} className="rounded-lg border border-line p-3">
            <div className="mb-1.5 flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
              <span className="font-mono text-sm font-semibold">{m.mount}</span>
              {m.fstype && <span className="text-[11px] text-muted">{m.fstype}</span>}
              <span className={`ml-auto text-sm font-semibold tabular-nums ${t.text}`}>{m.usedPct}%</span>
            </div>
            <div className="h-3 w-full overflow-hidden rounded-full bg-line/60">
              <div className={`h-full ${t.bar}`} style={{ width: `${Math.max(1, Math.min(100, m.usedPct))}%` }} />
            </div>
            <div className="mt-1 flex flex-wrap justify-between gap-x-3 text-xs text-muted">
              <span>使用 {fmtGB(m.usedKb)} / 全体 {fmtGB(m.totalKb)}</span>
              <span>空き {fmtGB(m.availKb)}</span>
            </div>
            <div className="mt-2.5">
              <Spark series={m.series} red={red} amber={amber} />
            </div>
            <p className={`mt-1.5 text-xs ${/満杯|逼迫/.test(m.projection) ? t.text : 'text-muted'}`}>{m.projection}</p>
          </div>
        );
      })}
    </div>
  );
}
