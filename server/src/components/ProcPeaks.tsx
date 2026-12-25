'use client';

import { useEffect, useRef, useState, useCallback } from 'react';
import { MaskFree } from '@/components/Mask';

// Long-term process-load trend ("heaviest moment per hour" from host_proc_peak) with a click-to-explain
// culprit panel. Clicking any point loads that moment's top processes + the lifecycle events and process
// alerts in that hour, so a past spike can be explained without keeping full per-process detail forever.
interface TopP { name: string; cpu: number; rssMb: number }
interface Point { hour: string; scannedAt: string; label: string; cpu: number; procs: number; rssMb: number; memUsedMb: number; swapUsedMb: number; top: TopP[] }
interface Peak { index: number; label: string; scannedAt: string; cpu: number; who: string }
interface Series { rangeKey: string; mode: string; bucketLabel: string; rawAvailable: boolean; ncpu: number; memTotalMb: number; points: Point[]; peak: Peak | null }
interface AtTop { pid: number; usr: string; cmd: string; cpu: number; rssMb: number }
interface AtEvt { kind: string; name: string; cmd: string; usr: string; at: string; durSec: number; running: boolean }
interface AtData { when: string; detail: boolean; cpuTotal: number; ncpu: number; procs: number; top: AtTop[]; events: AtEvt[]; windowTotal: number; alerts: { severity: string; title: string }[] }

const COLORS = ['#2557d6', '#7c5cd6', '#0d8f82', '#d08a0b', '#d33a3a', '#5a6b7d'];
const OTHER = '#9aa7b6';
const RANGES: { k: string; label: string }[] = [
  { k: '30m', label: '30分' }, { k: '1h', label: '1時間' }, { k: '3h', label: '3時間' }, { k: '12h', label: '12時間' },
  { k: '24h', label: '24時間' }, { k: '7d', label: '7日' }, { k: '30d', label: '30日' },
];
const fmtMB = (v: number) => (v >= 1024 ? (v / 1024).toFixed(1) + 'G' : Math.round(v) + 'M');
const fmtTime = (iso: string) => { const d = new Date(iso); const p = (n: number) => String(n).padStart(2, '0'); return `${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`; };
const hhmm = (iso: string) => { const d = new Date(iso); const p = (n: number) => String(n).padStart(2, '0'); return `${p(d.getHours())}:${p(d.getMinutes())}`; };
const fmtDur = (s: number) => { if (s < 90) return `${Math.max(1, Math.round(s))}秒`; const m = Math.round(s / 60); if (m < 90) return `${m}分`; const h = Math.round(m / 60); return h < 48 ? `${h}時間` : `${Math.round(h / 24)}日`; };

// Turn the per-point top-offender lists into stacked series (up to 6 named processes + その他), using the
// field (cpu or rssMb) selected. The total for the "その他" band is pointTotal − Σ(named).
function buildStack(points: Point[], field: 'cpu' | 'rssMb', totalOf: (p: Point) => number) {
  const byName = new Map<string, number>();
  for (const p of points) for (const t of p.top) byName.set(t.name, (byName.get(t.name) ?? 0) + t[field]);
  const names = [...byName.entries()].sort((a, b) => b[1] - a[1]).slice(0, 6).map((e) => e[0]);
  const series = names.map((name, i) => ({
    name, color: COLORS[i % COLORS.length],
    vals: points.map((p) => p.top.filter((t) => t.name === name).reduce((a, t) => a + t[field], 0)),
  }));
  const other = points.map((p, i) => Math.max(0, totalOf(p) - series.reduce((a, s) => a + s.vals[i], 0)));
  if (other.some((v) => v > 0)) series.push({ name: 'その他', color: OTHER, vals: other });
  return series;
}

function Chart({ points, series, h, unit, limit, sel, onPick }: {
  points: Point[]; series: { name: string; color: string; vals: number[] }[]; h: number; unit: '%' | 'M';
  limit?: { value: number; label: string }; sel: number | null; onPick: (i: number) => void;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const [w, setW] = useState(600);
  const [hi, setHi] = useState<number | null>(null);
  useEffect(() => {
    const el = ref.current; if (!el) return;
    const m = () => setW(Math.max(200, Math.round(el.clientWidth)));
    m(); const ro = new ResizeObserver(m); ro.observe(el); return () => ro.disconnect();
  }, []);
  const n = points.length;
  const pad = { l: unit === 'M' ? 40 : 36, r: 8, t: 10, b: 18 };
  if (!n) return <div ref={ref} style={{ height: h }} className="flex items-center justify-center text-xs text-muted">データがありません（収集が進むと表示されます）</div>;
  const stackTot = points.map((_, i) => series.reduce((a, s) => a + (s.vals[i] || 0), 0));
  const dataMax = Math.max(1, ...stackTot, limit?.value ?? 0);
  const step = unit === 'M' ? 500 : (limit ? Math.max(100, limit.value) : 100);
  const ymax = Math.max(step, Math.ceil(dataMax / step) * step);
  const plotW = Math.max(1, w - pad.l - pad.r);
  const X = (i: number) => pad.l + plotW * i / Math.max(1, n - 1);
  const Y = (v: number) => pad.t + (h - pad.t - pad.b) * (1 - Math.min(v, ymax) / ymax);
  const fmtY = (v: number) => (unit === 'M' ? (v >= 1024 ? (v / 1024).toFixed(1) + 'G' : v + 'M') : Math.round(v) + '%');
  const fmtV = (v: number) => (unit === 'M' ? fmtMB(v) : Math.round(v) + '%');

  let cum = points.map(() => 0);
  const polys = series.map((s) => {
    const top = cum.map((c, i) => c + (s.vals[i] || 0));
    const up = top.map((v, i) => `${X(i).toFixed(1)},${Y(v).toFixed(1)}`);
    const dn = cum.map((v, i) => `${X(i).toFixed(1)},${Y(v).toFixed(1)}`).reverse();
    cum = top; return { pts: up.concat(dn).join(' '), color: s.color };
  });
  const idxAt = (clientX: number) => { const el = ref.current; if (!el) return 0; const r = el.getBoundingClientRect(); return Math.max(0, Math.min(n - 1, Math.round((clientX - r.left - pad.l) / plotW * (n - 1)))); };
  const rows = hi == null ? [] : series.map((s) => ({ name: s.name, color: s.color, v: s.vals[hi] || 0 })).filter((r) => r.v > 0.5).reverse();
  const flip = hi != null && X(hi) > w * 0.6;

  return (
    <div ref={ref} className="relative cursor-pointer"
      onMouseMove={(e) => setHi(idxAt(e.clientX))} onMouseLeave={() => setHi(null)}
      onClick={(e) => onPick(idxAt(e.clientX))}>
      <svg viewBox={`0 0 ${w} ${h}`} preserveAspectRatio="none" width="100%" height={h} style={{ display: 'block' }}>
        {[0, 1, 2].map((g) => { const y = pad.t + (h - pad.t - pad.b) * g / 2; return (
          <g key={g}><line x1={pad.l} y1={y} x2={w - pad.r} y2={y} stroke="var(--line)" opacity={0.5} />
            <text x={pad.l - 3} y={y + 3} textAnchor="end" fontSize={9} fill="var(--muted)">{fmtY(ymax * (1 - g / 2))}</text></g>); })}
        {polys.map((p, i) => <polygon key={i} points={p.pts} fill={p.color} opacity={0.88} />)}
        {limit && limit.value > 0 && (
          <g><line x1={pad.l} y1={Y(limit.value)} x2={w - pad.r} y2={Y(limit.value)} stroke="#dc2626" strokeWidth={1.1} strokeDasharray="4 3" vectorEffect="non-scaling-stroke" />
            <text x={w - pad.r} y={Y(limit.value) - 3} textAnchor="end" fontSize={9} fill="#dc2626">{limit.label}</text></g>
        )}
        {[0, n - 1].map((i) => <text key={i} x={X(i)} y={h - 4} textAnchor={i === 0 ? 'start' : 'end'} fontSize={9} fill="var(--muted)">{points[i].label}</text>)}
        {sel != null && sel >= 0 && sel < n && <line x1={X(sel)} y1={pad.t} x2={X(sel)} y2={h - pad.b} stroke="var(--accent)" strokeWidth={1.4} vectorEffect="non-scaling-stroke" />}
        {hi != null && <line x1={X(hi)} y1={pad.t} x2={X(hi)} y2={h - pad.b} stroke="var(--muted)" strokeWidth={1} vectorEffect="non-scaling-stroke" opacity={0.6} />}
      </svg>
      {hi != null && (
        <div className="pointer-events-none absolute z-10 rounded border border-line bg-panel px-2 py-1 text-[11px] shadow-md"
          style={{ top: pad.t, left: flip ? undefined : Math.min(X(hi) + 8, w - 8), right: flip ? Math.max(w - X(hi) + 8, 8) : undefined }}>
          <div className="mb-0.5 font-mono text-muted">{points[hi].label}</div>
          {rows.map((r, i) => (
            <div key={i} className="flex items-center gap-1 whitespace-nowrap">
              <span className="inline-block h-2 w-2 rounded-sm" style={{ background: r.color }} />
              <span className="max-w-[140px] truncate">{r.name}</span>
              <span className="ml-auto pl-2 font-mono font-semibold">{fmtV(r.v)}</span>
            </div>
          ))}
          <div className="mt-0.5 flex gap-1 border-t border-line pt-0.5 font-mono"><span>合計</span><span className="ml-auto pl-2 font-semibold">{fmtV(stackTot[hi])}</span></div>
          <div className="mt-0.5 text-[10px] text-accent">クリックで詳細</div>
        </div>
      )}
    </div>
  );
}

const SEVC: Record<string, string> = { critical: 'bg-red-600 text-white', high: 'bg-red-100 text-red-700 dark:bg-red-950 dark:text-red-200', medium: 'bg-amber-100 text-amber-800 dark:bg-amber-950 dark:text-amber-200', low: 'bg-slate-200 text-slate-600 dark:bg-slate-800 dark:text-slate-300' };

export function ProcPeaks({ host }: { host: string }) {
  const [range, setRange] = useState('7d');
  const [mode, setMode] = useState<'peak' | 'raw'>('peak'); // 実測(raw) / ピーク(peak)
  const isLong = range === '7d' || range === '30d'; // no raw data beyond the 7-day detail window
  const effMode = isLong ? 'peak' : mode; // raw auto-falls back to peak for long ranges
  const [d, setD] = useState<Series | null>(null);
  const [loading, setLoading] = useState(false);
  const [sel, setSel] = useState<number | null>(null);
  const [at, setAt] = useState<AtData | null>(null);
  const [atLoading, setAtLoading] = useState(false);

  useEffect(() => {
    if (!host) return;
    setLoading(true); setSel(null); setAt(null);
    fetch(`/api/procpeaks?host=${host}&range=${range}&mode=${effMode}`).then((r) => r.json()).then((j: Series) => {
      setD(j);
      if (j.peak) pick(j.points, j.peak.index); // open the peak by default
    }).catch(() => setD(null)).finally(() => setLoading(false));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [host, range, effMode]);

  const pick = useCallback((points: Point[], i: number) => {
    const p = points[i]; if (!p) return;
    setSel(i); setAtLoading(true); setAt(null);
    fetch(`/api/procpeaks/at?host=${host}&t=${encodeURIComponent(p.scannedAt)}`).then((r) => r.json()).then((j: AtData) => setAt(j)).catch(() => setAt(null)).finally(() => setAtLoading(false));
  }, [host]);

  const points = d?.points ?? [];
  // CPU is shown as "% of capacity" (summed %CPU ÷ cores) so it uses the SAME 0–100% scale as the ホスト
  // 俯瞰 (/hosts). Each process band is its share of capacity; a point's stack is clamped to 100% (full),
  // matching the fleet chart. When cores are unknown we fall back to raw summed %CPU.
  const cap = d?.ncpu ? d.ncpu * 100 : 0;
  const cpuSeries = buildStack(points, 'cpu', (p) => p.cpu);
  if (cap) {
    for (const s of cpuSeries) s.vals = s.vals.map((v) => (v / cap) * 100);
    points.forEach((_, i) => {
      const tot = cpuSeries.reduce((a, s) => a + s.vals[i], 0);
      if (tot > 100) for (const s of cpuSeries) s.vals[i] = (s.vals[i] * 100) / tot; // clamp a full-capacity spike to 100%
    });
  }
  // Memory = TRUE used RAM + swap (from host_sys), not summed RSS — RSS double-counts shared memory. The
  // per-process RSS breakdown is still available in the culprit panel on click.
  const memSeries = [
    { name: '実使用RAM', color: '#2557d6', vals: points.map((p) => p.memUsedMb) },
    { name: 'スワップ', color: '#d33a3a', vals: points.map((p) => p.swapUsedMb) },
  ];
  const cpuLimit = cap ? { value: 100, label: `上限 100%（${d!.ncpu}コア）` } : undefined;
  const peakPct = d?.peak ? (cap ? Math.min(100, Math.round((d.peak.cpu / cap) * 100)) : d.peak.cpu) : 0;
  const peakFull = !!(d?.peak && cap && d.peak.cpu >= cap);
  const memLimit = d?.memTotalMb ? { value: d.memTotalMb, label: `物理RAM ${fmtMB(d.memTotalMb)}` } : undefined;
  const selP = sel != null ? points[sel] : null;

  return (
    <div className="space-y-3 rounded-lg border border-line p-3">
      <div className="space-y-2">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-sm font-semibold">負荷の推移（重い時間をクリックで原因表示）</span>
          {d && <span className="rounded-full border border-line px-2 py-0.5 text-[11px] text-muted">{effMode === 'raw' ? '実測' : 'ピーク'}・{d.bucketLabel}</span>}
        </div>
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
          <span className="flex flex-wrap gap-1">
            {RANGES.map((r) => (
              <button key={r.k} type="button" onClick={() => setRange(r.k)} aria-pressed={range === r.k}
                className={`rounded-full border px-2.5 py-1 text-xs font-semibold ${range === r.k ? 'border-transparent bg-accent text-white dark:text-black' : 'border-line text-muted hover:text-fg'}`}>{r.label}</button>
            ))}
          </span>
          <span className="flex items-center gap-1 sm:ml-auto" title={isLong ? '実測（生データ）は7日以内のみ。長い期間はピークで表示します。' : undefined}>
            <span className="text-[11px] text-muted">表示:</span>
            <button type="button" onClick={() => setMode('raw')} disabled={isLong} aria-pressed={effMode === 'raw'}
              className={`rounded-full border px-2.5 py-1 text-xs font-semibold disabled:opacity-40 ${effMode === 'raw' ? 'border-transparent bg-accent text-white dark:text-black' : 'border-line text-muted hover:text-fg'}`}>実測</button>
            <button type="button" onClick={() => setMode('peak')} aria-pressed={effMode === 'peak'}
              className={`rounded-full border px-2.5 py-1 text-xs font-semibold ${effMode === 'peak' ? 'border-transparent bg-accent text-white dark:text-black' : 'border-line text-muted hover:text-fg'}`}>ピーク</button>
          </span>
        </div>
        <p className="text-[11px] text-muted">{effMode === 'raw' ? '実測：毎分の実際の負荷。静かな時間も含め上下がそのまま見えます（7日以内）。' : 'ピーク：各区切りで最も重かった瞬間。期間が長いほど区切りを粗く取り、スパイクを見逃しません。'}</p>
      </div>

      {d?.peak && points.length > 0 && (
        <button type="button" onClick={() => pick(points, d.peak!.index)}
          className="flex w-full flex-wrap items-center gap-2 rounded-lg border border-red-300 bg-red-50 px-3 py-2 text-left text-sm hover:bg-red-100 dark:border-red-900 dark:bg-red-950/40">
          <span>🔺 この期間のピーク：<b className="text-red-600">{d.peak.label}</b>　CPU <b className="text-red-600">{peakPct}%</b>{cap ? `（容量比${peakFull ? '・全コア占有' : ''}）` : ''}　主因 <b>{d.peak.who}</b></span>
          <span className="ml-auto text-[11px] text-accent">その瞬間へ →</span>
        </button>
      )}

      {loading ? <p className="py-6 text-center text-xs text-muted">読み込み中…</p> : (
        <>
          <div>
            <div className="mb-1 flex flex-wrap items-baseline gap-x-2"><span className="text-xs font-semibold">CPU（容量比 ％・プロセス別の積み上げ）</span>{cpuLimit && <span className="text-[11px] text-muted">{cpuLimit.label}・コア数で正規化（ホスト俯瞰と同じ物差し）</span>}</div>
            <Chart points={points} series={cpuSeries} h={160} unit="%" limit={cpuLimit} sel={sel} onPick={(i) => pick(points, i)} />
            <div className="mt-1 flex flex-wrap gap-2 text-[11px] text-muted">{cpuSeries.map((s, i) => <span key={i} className="inline-flex items-center gap-1"><span className="inline-block h-2.5 w-2.5 rounded-sm" style={{ background: s.color }} />{s.name}</span>)}</div>
          </div>
          <div>
            <div className="mb-1 flex flex-wrap items-baseline gap-x-2"><span className="text-xs font-semibold">メモリ（実使用RAM＋スワップ）</span>{memLimit && <span className="text-[11px] text-muted">{memLimit.label}</span>}<span className="text-[11px] text-muted">内訳(プロセス別)はクリックで表示</span></div>
            <Chart points={points} series={memSeries} h={140} unit="M" limit={memLimit} sel={sel} onPick={(i) => pick(points, i)} />
            <div className="mt-1 flex flex-wrap gap-2 text-[11px] text-muted">{memSeries.map((s, i) => <span key={i} className="inline-flex items-center gap-1"><span className="inline-block h-2.5 w-2.5 rounded-sm" style={{ background: s.color }} />{s.name}</span>)}</div>
          </div>
        </>
      )}

      {/* 犯人パネル */}
      {selP && (
        <div className="overflow-hidden rounded-lg border border-accent">
          <div className="flex flex-wrap items-center gap-2 border-b border-line bg-bg px-3 py-2">
            <span className="font-bold tabular-nums">🕒 {at ? fmtTime(at.when) : selP.label}</span>
            {at && <span className="rounded-full border border-line bg-panel px-2 py-0.5 text-[11px] text-muted">CPU合計 {at.cpuTotal}%{at.ncpu ? ` / ${at.ncpu * 100}%` : ''}</span>}
            {at && <span className="rounded-full border border-line bg-panel px-2 py-0.5 text-[11px] text-muted">プロセス {at.procs}</span>}
            {at && <span className="rounded-full border border-line bg-panel px-2 py-0.5 text-[11px] text-muted">{at.detail ? '明細あり' : '要約（上位のみ）'}</span>}
          </div>
          <div className="grid gap-4 p-3 sm:grid-cols-2">
            <div className="min-w-0">
              <div className="mb-1 text-xs font-semibold text-muted">この瞬間のプロセス（%CPU 降順）</div>
              {atLoading ? <p className="py-3 text-xs text-muted">読み込み中…</p> : at && at.top.length ? (
                <ul className="divide-y divide-line">{at.top.map((p, i) => (
                  <li key={i} className="flex items-center gap-2 py-1 text-xs">
                    <span className="min-w-0 flex-1 truncate font-mono" title={p.cmd}>{p.cpu >= (at.ncpu ? at.ncpu * 100 : 100) * 0.9 && <span className="mr-1 font-bold text-red-600">⚠</span>}<MaskFree>{p.cmd}</MaskFree></span>
                    <span className="shrink-0 font-mono font-bold tabular-nums">{p.cpu}%</span>
                    <span className="shrink-0 font-mono tabular-nums text-muted">{fmtMB(p.rssMb)}</span>
                  </li>
                ))}</ul>
              ) : <p className="py-3 text-xs text-muted">この時刻の内訳はありません。</p>}
            </div>
            <div className="min-w-0">
              <div className="mb-1 text-xs font-semibold text-muted">同時刻の出来事</div>
              {atLoading ? <p className="text-xs text-muted">…</p> : at && (at.alerts.length || at.events.length) ? (
                <ul className="space-y-1.5">
                  {at.alerts.map((a, i) => (
                    <li key={`a${i}`} className="flex items-start gap-2 text-xs">
                      <span className={`shrink-0 rounded px-1.5 py-0.5 text-[10px] font-bold ${SEVC[a.severity] ?? ''}`}>{a.severity}</span>
                      <span className="min-w-0 break-words">{a.title}</span>
                    </li>
                  ))}
                  {at.events.map((e, i) => (
                    <li key={`e${i}`} className="flex items-center gap-2 text-xs">
                      <span className={`shrink-0 font-semibold ${e.kind === 'start' ? 'text-emerald-600' : 'text-muted'}`}>{e.kind === 'start' ? '▶起動' : '■終了'}</span>
                      <span className="min-w-0 flex-1 truncate font-mono" title={e.cmd}><MaskFree>{e.name}</MaskFree></span>
                      <span className="shrink-0 whitespace-nowrap text-muted">{hhmm(e.at)}{e.running ? `・稼働${fmtDur(e.durSec)}` : `・${fmtDur(e.durSec)}`}</span>
                    </li>
                  ))}
                  {at.windowTotal > at.events.length && <li className="text-[11px] text-muted" title="短命プロセス・カーネルスレッド・定常接続などを含む">ほか {at.windowTotal - at.events.length} 件（短命・定常など・省略）</li>}
                </ul>
              ) : <p className="text-xs text-muted">主な起動/終了・アラートはありません（定常）。</p>}
            </div>
          </div>
        </div>
      )}
      <p className="text-[11px] text-muted">※ 直近は明細（全プロセス）で細かく、過去は各時間のピーク（上位プロセス）で軽量に保存します。「重かった時間」をクリックすると、その瞬間の内訳・起動/終了・アラートをまとめて表示します。</p>
    </div>
  );
}
