'use client';

// 資産 ▸ ホスト の俯瞰ダッシュボード。ホストごとに1行で、CPU・メモリ・ストレージを同じ幅の時系列面グラフ
// カード（軸目盛り＋マウスオーバーで値表示）で横並びに見せる。悪い順に上から並び、行クリックで個別ホスト
// 詳細へ。データは host_sys（メモリ）/ host_proc（CPU合算）/ disk_daily・host_disk（ストレージ）の時系列。
import { useRouter } from 'next/navigation';
import { useRef, useState } from 'react';
import { Masked } from '@/components/Mask';

export interface FleetHost {
  id: string; name: string; kind: string; online: boolean;
  cpu: number[]; mem: number[]; sto: number[]; // 0..100, oldest→newest (≤30 pts); empty = no data
}

type Band = 'q' | 'w' | 'c';
const band = (v: number): Band => (v >= 85 ? 'c' : v >= 60 ? 'w' : 'q');
const STROKE: Record<Band, string> = { q: '#0e9488', w: '#d97706', c: '#dc2626' };
const VALCLS: Record<Band, string> = { q: 'text-fg', w: 'text-amber-600 dark:text-amber-400', c: 'text-red-600 dark:text-red-400' };
const last = (a: number[]) => (a.length ? a[a.length - 1] : 0);
const worstOf = (h: FleetHost) => Math.max(last(h.cpu), last(h.mem), last(h.sto));

// mini area-line chart (mirrors the per-host page Chart: gridlines 0/50/100 + 12% area + line), scaled to
// fill its box via preserveAspectRatio="none"; the endpoint/hover markers are HTML positioned by percent.
const VW = 240, VH = 100, PAD = 5;
function pathFor(vals: number[]) {
  const n = vals.length;
  const X = (i: number) => (n <= 1 ? VW : (i / (n - 1)) * VW);
  const Y = (v: number) => VH - PAD - (v / 100) * (VH - 2 * PAD);
  const pts = vals.map((v, i) => `${X(i).toFixed(1)},${Y(v).toFixed(1)}`).join(' ');
  return { pts, areaTail: `${VW},${Y(0).toFixed(1)} 0,${Y(0).toFixed(1)}`, y0: Y(0).toFixed(1) };
}

function MetricCard({ label, vals, unit }: { label: string; vals: number[]; unit: '分' | '日' }) {
  const [hi, setHi] = useState<number | null>(null);
  const plotRef = useRef<HTMLDivElement>(null);
  const has = vals.length > 0;
  const now = last(vals);
  const b = band(now);
  const d = has ? Math.round((now - vals[0]) * 10) / 10 : 0;
  const darr = d > 0.5 ? '▲' : d < -0.5 ? '▼' : '▬';
  const { pts, areaTail, y0 } = pathFor(vals);
  const stroke = STROKE[b];

  const onMove = (clientX: number) => {
    const el = plotRef.current; if (!el || vals.length === 0) return;
    const r = el.getBoundingClientRect();
    const fx = Math.min(1, Math.max(0, (clientX - r.left) / r.width));
    setHi(Math.round(fx * (vals.length - 1)));
  };
  const xp = hi == null ? 0 : (vals.length <= 1 ? 100 : (hi / (vals.length - 1)) * 100);
  const yp = hi == null ? 0 : 100 - vals[hi] / 100 * 100;
  const endYp = has ? 100 - now / 100 * 100 : 0;

  return (
    <div className="flex min-w-0 flex-col rounded-lg border border-line bg-bg/40 px-2.5 py-2">
      <div className="mb-1 flex items-baseline gap-1.5">
        <span className="text-[10.5px] font-semibold tracking-wide text-muted">{label}</span>
        {has ? <>
          <span className={`ml-auto font-mono text-[14px] font-semibold tabular-nums ${VALCLS[b]}`}>{Math.round(now)}<small className="text-[9px] font-normal text-muted">%</small></span>
          <span className={`font-mono text-[9.5px] font-semibold ${VALCLS[b]}`}>{darr}{d > 0 ? '+' : ''}{d}</span>
        </> : <span className="ml-auto text-[10px] text-muted">データなし</span>}
      </div>
      <div className="grid" style={{ gridTemplateColumns: '24px 1fr', gridTemplateRows: '60px 12px', columnGap: 4 }}>
        <div className="flex flex-col justify-between py-px pr-0.5 text-right font-mono text-[8px] tabular-nums text-muted" style={{ gridRow: 1, gridColumn: 1 }}>
          <span>100</span><span>50</span><span>0</span>
        </div>
        <div
          ref={plotRef}
          className="relative cursor-crosshair"
          style={{ gridRow: 1, gridColumn: 2 }}
          onMouseMove={(e) => onMove(e.clientX)}
          onMouseLeave={() => setHi(null)}
          onTouchMove={(e) => onMove(e.touches[0].clientX)}
        >
          <svg viewBox={`0 0 ${VW} ${VH}`} preserveAspectRatio="none" aria-hidden className="block h-full w-full">
            {[0, 50, 100].map((g) => { const y = (VH - PAD - (g / 100) * (VH - 2 * PAD)).toFixed(1); return <line key={g} x1="0" y1={y} x2={VW} y2={y} stroke="#94a3b8" strokeOpacity="0.22" strokeWidth="1" vectorEffect="non-scaling-stroke" />; })}
            {has && <>
              <polygon points={`${pts} ${areaTail}`} fill={stroke} opacity="0.14" />
              <polyline points={pts} fill="none" stroke={stroke} strokeWidth="1.9" strokeLinejoin="round" strokeLinecap="round" vectorEffect="non-scaling-stroke" />
            </>}
          </svg>
          {has && <span className="pointer-events-none absolute h-[6px] w-[6px] -translate-x-1/2 -translate-y-1/2 rounded-full ring-2 ring-panel" style={{ left: '100%', top: `${endYp}%`, background: stroke }} />}
          {hi != null && <>
            <span className="pointer-events-none absolute inset-y-0 w-px bg-fg/30" style={{ left: `${xp}%` }} />
            <span className="pointer-events-none absolute h-[7px] w-[7px] -translate-x-1/2 -translate-y-1/2 rounded-full bg-fg ring-2 ring-panel" style={{ left: `${xp}%`, top: `${yp}%` }} />
            <span className="pointer-events-none absolute z-10 -translate-y-[128%] whitespace-nowrap rounded-md bg-fg px-1.5 py-0.5 font-mono text-[10.5px] font-semibold text-bg"
              style={{ left: `${xp}%`, transform: `translate(${xp < 16 ? '-6%' : xp > 84 ? '-94%' : '-50%'}, -128%)`, top: `${yp}%` }}>
              {Math.round(vals[hi])}% <span className="font-normal opacity-70">{vals.length - 1 - hi === 0 ? '今' : `${vals.length - 1 - hi}${unit}前`}</span>
            </span>
          </>}
        </div>
        <div className="flex justify-between pt-0.5 text-[8px] text-muted" style={{ gridRow: 2, gridColumn: 2 }}>
          <span>{unit === '分' ? '30分前' : '30日前'}</span><span>今</span>
        </div>
      </div>
    </div>
  );
}

export function FleetOverview({ hosts }: { hosts: FleetHost[] }) {
  const router = useRouter();
  const rows = [...hosts].sort((a, b) => worstOf(b) - worstOf(a));
  const crit = rows.filter((h) => worstOf(h) >= 85).length;
  const warn = rows.filter((h) => { const w = worstOf(h); return w >= 60 && w < 85; }).length;
  const summary = `${rows.length} ホスト` + (crit || warn ? '・' + [crit ? `${crit}台 逼迫` : '', warn ? `${warn}台 注意` : ''].filter(Boolean).join(' / ') : '・全台 正常');

  if (rows.length === 0) return <p className="text-sm text-muted">資源スナップショットはまだありません（エージェントの次回収集で表示されます）。</p>;
  return (
    <div className="space-y-3">
      <p className="text-xs text-muted">{summary}・悪い順。CPU/メモリは直近30分、ストレージは直近30日。行をクリックで個別ホストの詳細へ。</p>
      <div className="overflow-x-auto overscroll-x-contain">
        <div style={{ minWidth: 700 }}>
          <div className="grid gap-x-3.5 px-3 pb-2 text-[10.5px] font-semibold uppercase tracking-wide text-muted" style={{ gridTemplateColumns: '150px 1fr 1fr 1fr' }}>
            <span className="normal-case">ホスト</span><span>CPU</span><span>メモリ</span><span>ストレージ</span>
          </div>
          <div className="space-y-2">
            {rows.map((h) => {
              const w = worstOf(h);
              const edge = w >= 85 ? 'border-l-red-500' : w >= 60 ? 'border-l-amber-500' : 'border-l-line';
              return (
                <div key={h.id} role="button" tabIndex={0}
                  onClick={() => router.push(`/hosts/${h.id}`)}
                  onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); router.push(`/hosts/${h.id}`); } }}
                  className={`grid cursor-pointer items-stretch gap-x-3.5 rounded-xl border border-line border-l-[3px] ${edge} bg-panel px-3.5 py-3 hover:bg-bg/50 focus:outline-none focus-visible:ring-2 focus-visible:ring-accent`}
                  style={{ gridTemplateColumns: '150px 1fr 1fr 1fr' }}>
                  <div className="flex items-center gap-2 self-center">
                    <span className="truncate text-[13.5px] font-semibold"><Masked kind="host">{h.name}</Masked></span>
                    <span className="shrink-0 rounded border border-line px-1 text-[9.5px] font-semibold uppercase leading-[14px] tracking-wide text-muted">{h.kind}</span>
                  </div>
                  <MetricCard label="CPU" vals={h.cpu} unit="分" />
                  <MetricCard label="メモリ" vals={h.mem} unit="分" />
                  <MetricCard label="ストレージ" vals={h.sto} unit="日" />
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </div>
  );
}
