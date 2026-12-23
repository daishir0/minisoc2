'use client';

import { useEffect, useRef, useState } from 'react';
import { Masked, MaskFree } from '@/components/Mask';
import { LiveBadge } from '@/components/LiveBadge';

// Per-host process dashboard: suspicious alerts, memory (stacked RSS by top process) and CPU time series,
// a searchable ps inventory, and per-PID CPU/RSS trends — all from /api/processes (host_proc snapshots).
interface Pid { pid: number; name: string; cpu: number[]; rss: number[] }
interface Data {
  scans: string[];
  summary: { procs: number; users: number; maxCpu: number; maxRssMb: number } | null;
  ps: { usr: string; pid: number; cpu: number; rssMb: number; stat: string; exe: string | null; deleted: boolean; cmd: string }[];
  memStack: { name: string; rss: number[] }[];
  cpuTotal: number[];
  memUsed: number[];
  swapUsed: number[];
  sys: { memTotalMb: number; swapTotalMb: number; ncpu: number } | null;
  pids: Pid[];
  suspicious: { severity: string; title: string; detail: string }[];
}
interface LiveProc { pid: number; ppid: number; user: string; cpu: number; rss: number; cmd: string }
interface LiveFrame { scannedAt: string; sys: { memUsedKb: number; memTotalKb: number; swapUsedKb: number; swapTotalKb: number; ncpu: number } | null; procs: LiveProc[] }
// Client-side behavioural flags for the live ps view (mirror of procscan's snapshot heuristics; the worker
// still raises the authoritative kind='proc' alerts). cmd-based + parent→child via the live frame's ppids.
const RSHELL_C = /\/dev\/tcp\/|\bbash\s+-i\b|\bsh\s+-i\b|0>&1|\bnc\b[^|]*\s-e\b/i;
const MINER_C = /xmrig|minerd|cpuminer|stratum\+tcp|--donate-level|cryptonight|nicehash/i;
const RECON_C = /^\/(?:tmp|dev\/shm|var\/tmp)\//;
const WEBSVC_C = /^(?:httpd|apache2?|nginx|php-fpm[0-9.]*|php[0-9.]*|node|java|mysqld|mariadbd|postgres|redis-server|caddy|lighttpd|gunicorn|uwsgi)$/i;
const SHELLY_C = /^(?:bash|sh|dash|zsh|ksh|nc|ncat|netcat|socat|curl|wget|python[0-9.]*|perl|ruby|telnet)$/i;
const cmdBase = (cmd: string) => (cmd.split(' ')[0] || '').replace(/.*\//, '');
function liveFlag(cmd: string, ppid: number | undefined, byPid: Map<number, string>): string | null {
  if (RSHELL_C.test(cmd)) return 'リバースシェルの疑い';
  if (MINER_C.test(cmd)) return 'マイナーの疑い';
  if (RECON_C.test(cmd.split(' ')[0] || '')) return '一時ディレクトリから実行';
  if (ppid) { const parent = byPid.get(ppid); if (parent && WEBSVC_C.test(parent) && SHELLY_C.test(cmdBase(cmd))) return `不審な親子：${parent} → ${cmdBase(cmd)}`; }
  return null;
}
const COLORS = ['#2557d6', '#7c5cd6', '#0d8f82', '#d08a0b', '#d33a3a', '#5a6b7d', '#9aa7b6'];
type PsKey = 'usr' | 'pid' | 'cpu' | 'rssMb' | 'stat' | 'conn' | 'cmd';
const fmtMB = (v: number) => (v >= 1024 ? (v / 1024).toFixed(1) + 'GB' : v + 'MB');

const SEVC: Record<string, string> = { critical: 'bg-red-600 text-white', high: 'bg-red-100 text-red-700 dark:bg-red-950 dark:text-red-200', medium: 'bg-amber-100 text-amber-800 dark:bg-amber-950 dark:text-amber-200', low: 'bg-slate-200 text-slate-600 dark:bg-slate-800 dark:text-slate-300' };

interface ChartSeries { name?: string; color: string; vals: number[] }

// Interactive SVG chart (stacked area for memory, single line otherwise) rendered in React so it can show
// a crosshair + tooltip on hover/touch. The viewBox width tracks the container's pixel width so, with
// preserveAspectRatio="none", horizontal scaling is 1:1 and the axis text is never stretched.
function Chart({ scans, series, mode, h, unit, pl, maxLine }: {
  scans: string[]; series: ChartSeries[]; mode: 'area' | 'line'; h: number; unit: string; pl: number;
  maxLine?: { value: number; label: string }; // red reference line (physical RAM total, cores×100%, …)
}) {
  const ref = useRef<HTMLDivElement>(null);
  const [w, setW] = useState(320);
  const [hi, setHi] = useState<number | null>(null);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const m = () => setW(Math.max(160, Math.round(el.clientWidth)));
    m();
    const ro = new ResizeObserver(m);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const n = scans.length;
  const pad = { l: pl, r: 6, t: 8, b: 16 };
  const stackTot = scans.map((_, i) => series.reduce((a, s) => a + (s.vals[i] || 0), 0));
  const dataMax = Math.max(1, ...(mode === 'area' ? stackTot : (series[0]?.vals ?? [0])));
  const rawMax = maxLine ? Math.max(dataMax, maxLine.value) : dataMax;
  const step = mode === 'area' ? 500 : 10;
  const ymax = Math.max(step, Math.ceil(rawMax / step) * step);
  const plotW = Math.max(1, w - pad.l - pad.r);
  const X = (i: number) => pad.l + plotW * i / Math.max(1, n - 1);
  const Y = (v: number) => pad.t + (h - pad.t - pad.b) * (1 - Math.min(v, ymax) / ymax);
  const fmtY = (v: number) => (unit === 'M' ? (v >= 1000 ? (v / 1024).toFixed(1) + 'G' : v + 'M') : Math.round(v) + unit);
  const fmtV = (v: number) => (unit === 'M' ? (v >= 1024 ? (v / 1024).toFixed(1) + 'G' : Math.round(v) + 'M') : (Math.round(v * 10) / 10) + unit);

  if (!n) return <div ref={ref} style={{ height: h }} />;

  // Stacked-area polygons (memory) with per-series cumulative tops captured for the hover dots.
  const tops: number[][] = [];
  let cum = scans.map(() => 0);
  const polys = series.map((s) => {
    const top = cum.map((c, i) => c + (s.vals[i] || 0));
    const up = top.map((v, i) => `${X(i).toFixed(1)},${Y(v).toFixed(1)}`);
    const dn = cum.map((v, i) => `${X(i).toFixed(1)},${Y(v).toFixed(1)}`).reverse();
    const pts = up.concat(dn).join(' ');
    cum = top; tops.push(top);
    return { pts, color: s.color };
  });
  const linePts = (series[0]?.vals ?? []).map((v, i) => `${X(i).toFixed(1)},${Y(v).toFixed(1)}`).join(' ');

  const onMove = (clientX: number) => {
    const el = ref.current; if (!el) return;
    const r = el.getBoundingClientRect();
    const i = Math.round((clientX - r.left - pad.l) / plotW * (n - 1));
    setHi(Math.max(0, Math.min(n - 1, i)));
  };

  // Tooltip rows: each series' value at the hovered scan (+ total for stacked area).
  const rows = hi == null ? [] : series.map((s) => ({ name: s.name, color: s.color, v: s.vals[hi] || 0 }));
  const flip = hi != null && X(hi) > w * 0.58;

  return (
    <div ref={ref} className="relative"
      onMouseMove={(e) => onMove(e.clientX)} onMouseLeave={() => setHi(null)}
      onTouchStart={(e) => onMove(e.touches[0].clientX)} onTouchMove={(e) => onMove(e.touches[0].clientX)} onTouchEnd={() => setHi(null)}>
      <svg viewBox={`0 0 ${w} ${h}`} preserveAspectRatio="none" width="100%" height={h} style={{ display: 'block' }}>
        {[0, 1, 2].map((g) => {
          const y = pad.t + (h - pad.t - pad.b) * g / 2;
          return (
            <g key={g}>
              <line x1={pad.l} y1={y} x2={w - pad.r} y2={y} stroke="var(--line)" opacity={0.5} />
              <text x={pad.l - 3} y={y + 3} textAnchor="end" fontSize={9} fill="var(--muted)">{fmtY(ymax * (1 - g / 2))}</text>
            </g>
          );
        })}
        {mode === 'area'
          ? polys.map((p, i) => <polygon key={i} points={p.pts} fill={p.color} opacity={0.85} />)
          : (<>
              <polygon points={`${linePts} ${X(n - 1)},${h - pad.b} ${X(0)},${h - pad.b}`} fill={series[0]?.color} opacity={0.12} />
              <polyline points={linePts} fill="none" stroke={series[0]?.color} strokeWidth={1.8} vectorEffect="non-scaling-stroke" />
            </>)}
        {maxLine && maxLine.value > 0 && (
          <g>
            <line x1={pad.l} y1={Y(maxLine.value)} x2={w - pad.r} y2={Y(maxLine.value)} stroke="#dc2626" strokeWidth={1.2} strokeDasharray="4 3" vectorEffect="non-scaling-stroke" />
            <text x={w - pad.r} y={Y(maxLine.value) - 3} textAnchor="end" fontSize={9} fill="#dc2626">{maxLine.label}</text>
          </g>
        )}
        {[0, n - 1].map((i) => (
          <text key={i} x={X(i)} y={h - 4} textAnchor={i === 0 ? 'start' : 'end'} fontSize={9} fill="var(--muted)">{scans[i]}</text>
        ))}
        {hi != null && (
          <g>
            <line x1={X(hi)} y1={pad.t} x2={X(hi)} y2={h - pad.b} stroke="var(--muted)" strokeWidth={1} vectorEffect="non-scaling-stroke" opacity={0.6} />
            {mode === 'area'
              ? tops.map((t, i) => <circle key={i} cx={X(hi)} cy={Y(t[hi])} r={2.5} fill={series[i].color} />)
              : <circle cx={X(hi)} cy={Y(series[0].vals[hi] || 0)} r={3} fill={series[0]?.color} />}
          </g>
        )}
      </svg>
      {hi != null && (
        <div className="pointer-events-none absolute z-10 rounded border border-line bg-panel px-2 py-1 text-[11px] shadow-md"
          style={{ top: pad.t, left: flip ? undefined : Math.min(X(hi) + 8, w - 8), right: flip ? Math.max(w - X(hi) + 8, 8) : undefined }}>
          <div className="mb-0.5 font-mono text-muted">{scans[hi]}</div>
          {rows.map((r, i) => (
            <div key={i} className="flex items-center gap-1 whitespace-nowrap">
              {r.name != null && <span className="inline-block h-2 w-2 rounded-sm" style={{ background: r.color }} />}
              {r.name != null && <span className="max-w-[140px] truncate">{r.name}</span>}
              <span className="ml-auto pl-2 font-mono font-semibold">{fmtV(r.v)}</span>
            </div>
          ))}
          {mode === 'area' && <div className="mt-0.5 flex gap-1 border-t border-line pt-0.5 font-mono"><span>合計</span><span className="ml-auto pl-2 font-semibold">{fmtV(stackTot[hi])}</span></div>}
        </div>
      )}
    </div>
  );
}

// `host` (optional) is supplied when the page's third-level host switcher (HostSubTabs, ?host=) drives the
// selection — then the internal dropdown is hidden and this is the single control. Without it, the component
// keeps its own dropdown (standalone use).
export function ProcessDashboard({ hosts, host: fixedHost }: { hosts: { id: string; name: string; kind: string }[]; host?: string }) {
  const controlled = fixedHost !== undefined;
  const [host, setHost] = useState(fixedHost || hosts[0]?.id || '');
  const [d, setD] = useState<Data | null>(null);
  const [loading, setLoading] = useState(false);
  const [q, setQ] = useState('');
  const [sel, setSel] = useState(0);
  const [sortK, setSortK] = useState<PsKey | ''>('');
  const [sortDir, setSortDir] = useState<1 | -1>(-1);
  const [live, setLive] = useState(false);
  const [frame, setFrame] = useState<LiveFrame | null>(null);
  const [cpuHist, setCpuHist] = useState<{ t: string; v: number }[]>([]);
  const [conns, setConns] = useState<Record<number, { raddr: string; rport: number }[]>>({});
  const [liveConn, setLiveConn] = useState(false);
  const [liveAt, setLiveAt] = useState<number | null>(null);

  // Pull hosts have no resident agent, but ps is a live reading over SSH — so the worker SSH-samples it
  // while watched (near-live, ~8s). Logs still lag, but process monitoring works. isPull only changes the
  // labelling / staleness threshold here.
  const isPull = hosts.find((h) => h.id === host)?.kind === 'pull';

  // Follow the URL-driven host when controlled by the shared switcher.
  useEffect(() => { if (controlled) setHost(fixedHost || hosts[0]?.id || ''); }, [controlled, fixedHost, hosts]);

  // Live process monitoring: while on, stream per-host snapshots over SSE (display-only, never persisted),
  // build a rolling live CPU series, and periodically pull the host's outbound connections to correlate by
  // pid. Closing the stream releases the server viewer lease (the agent stops sampling).
  useEffect(() => {
    if (!live || !host) return;
    setFrame(null); setCpuHist([]); setLiveConn(false); setLiveAt(null);
    const es = new EventSource(`/api/live/procs?host=${host}`);
    es.onopen = () => setLiveConn(true);
    es.onmessage = (ev) => {
      setLiveConn(true); setLiveAt(Date.now());
      let f: LiveFrame; try { f = JSON.parse(ev.data); } catch { return; }
      if (!f || !Array.isArray(f.procs)) return;
      setFrame(f);
      const cpuTot = f.procs.reduce((a, p) => a + (p.cpu || 0), 0);
      const t = new Date(f.scannedAt || Date.now()).toLocaleTimeString('ja-JP');
      setCpuHist((prev) => [...prev, { t, v: Math.round(cpuTot * 10) / 10 }].slice(-40));
    };
    es.onerror = () => setLiveConn(false); // EventSource retries
    return () => es.close();
  }, [live, host]);
  // Outbound connections for pid correlation — loaded for every host (so the normal ps table shows the 接続
  // column too), and refreshed every 15s while live monitoring is on.
  useEffect(() => {
    if (!host) { setConns({}); return; }
    let stop = false;
    const load = () => fetch(`/api/netconn?host=${host}`).then((r) => (r.ok ? r.json() : { conns: [] })).then((j) => {
      if (stop) return;
      const by: Record<number, { raddr: string; rport: number }[]> = {};
      for (const c of (j.conns ?? [])) if (c.pid) (by[c.pid] ??= []).push({ raddr: c.raddr, rport: c.rport });
      setConns(by);
    }).catch(() => { /* keep previous */ });
    load();
    const iv = live ? setInterval(load, 15_000) : null;
    return () => { stop = true; if (iv) clearInterval(iv); };
  }, [host, live]);

  useEffect(() => {
    if (!host) return;
    setLoading(true); setSel(0);
    fetch(`/api/processes?host=${host}`).then((r) => r.json()).then((j) => setD(j)).catch(() => setD(null)).finally(() => setLoading(false));
  }, [host]);

  // One ps table for the whole screen: it shows the LIVE snapshot while live monitoring is on, otherwise the
  // latest stored scan. Both rows carry a per-pid outbound-connection count (host_netconn, correlated by pid).
  interface PsRow { usr: string; pid: number; ppid?: number; cpu: number; rssMb: number; stat: string; cmd: string; deleted?: boolean; conn: number }
  const baseRows: PsRow[] = live && frame
    ? frame.procs.map((p) => ({ usr: p.user, pid: p.pid, ppid: p.ppid, cpu: Math.round(p.cpu * 10) / 10, rssMb: Math.round(p.rss / 1024), stat: '', cmd: p.cmd, conn: conns[p.pid]?.length ?? 0 }))
    : (d?.ps ?? []).map((p) => ({ usr: p.usr, pid: p.pid, cpu: p.cpu, rssMb: p.rssMb, stat: p.stat, cmd: p.cmd, deleted: p.deleted, conn: conns[p.pid]?.length ?? 0 }));
  // pid→command-basename map (live frame) for client-side parent→child flagging.
  const byPid = new Map<number, string>(live && frame ? frame.procs.map((p) => [p.pid, cmdBase(p.cmd)]) : []);
  const filtered = baseRows.filter((p) => { const s = q.trim().toLowerCase(); return !s || p.cmd.toLowerCase().includes(s) || p.usr.toLowerCase().includes(s); });
  // Default the live view to %CPU desc so the processes that actually move surface at the top (the agent's
  // raw order is low-pid idle daemons first, which makes the ticking values easy to miss). An explicit
  // column sort overrides this.
  const sk: PsKey | '' = sortK || (live ? 'cpu' : '');
  const skDir = sortK ? sortDir : -1;
  const ps = sk ? [...filtered].sort((a, b) => {
    const num = sk === 'pid' || sk === 'cpu' || sk === 'rssMb' || sk === 'conn';
    const c = num ? (a[sk] as number) - (b[sk] as number) : String(a[sk]).localeCompare(String(b[sk]));
    return c * skDir;
  }) : filtered;
  const onSort = (k: PsKey) => {
    if (sortK === k) setSortDir((dr) => (dr * -1) as 1 | -1);
    else { setSortK(k); setSortDir(k === 'usr' || k === 'stat' || k === 'cmd' ? 1 : -1); }
  };
  const Th = ({ k, label, className = '' }: { k: PsKey; label: string; className?: string }) => (
    <th onClick={() => onSort(k)} className={`cursor-pointer select-none hover:text-fg ${className}`} title="クリックで並び替え">
      {label}{sk === k ? <span className="ml-0.5">{skDir === 1 ? '▲' : '▼'}</span> : <span className="ml-0.5 opacity-30">↕</span>}
    </th>
  );
  const pid = d?.pids?.[sel];

  // Summary chips: live values from the current snapshot while monitoring, else the stored summary.
  const sum = live && frame
    ? {
        procs: frame.procs.length,
        users: new Set(frame.procs.map((p) => p.user)).size,
        maxCpu: Math.round(frame.procs.reduce((m, p) => Math.max(m, p.cpu), 0) * 10) / 10,
        maxRssMb: Math.round(frame.procs.reduce((m, p) => Math.max(m, p.rss), 0) / 1024),
        memTotalMb: frame.sys ? Math.round(frame.sys.memTotalKb / 1024) : null,
        swapTotalMb: frame.sys ? Math.round(frame.sys.swapTotalKb / 1024) : null,
        ncpu: frame.sys?.ncpu ?? null,
      }
    : d?.summary
      ? { procs: d.summary.procs, users: d.summary.users, maxCpu: d.summary.maxCpu, maxRssMb: d.summary.maxRssMb, memTotalMb: d.sys?.memTotalMb ?? null, swapTotalMb: d.sys?.swapTotalMb ?? null, ncpu: d.sys?.ncpu ?? null }
      : null;
  const flashN = (v: number | string) => live ? <b><span key={String(v)} className="cellflash">{v}</span></b> : <b>{v}</b>;

  return (
    <div className="space-y-4">
      <style>{`@keyframes cellflash{0%{background-color:rgba(250,204,21,.7)}100%{background-color:transparent}}.cellflash{display:inline-block;border-radius:3px;padding:0 2px;animation:cellflash 1s ease-out}`}</style>
      <div className="flex flex-wrap items-center gap-2">
        {!controlled && (
          <select value={host} onChange={(e) => setHost(e.target.value)} className="input w-auto text-sm">
            {hosts.map((h) => <option key={h.id} value={h.id}><Masked kind="host" k={h.id}>{h.name}</Masked>（{h.kind}）</option>)}
          </select>
        )}
        <span className="text-xs text-muted">{loading ? '読み込み中…' : d?.scans?.length ? `直近 ${d.scans.length} スキャン` : (host ? 'このホストのプロセス情報はまだありません' : '')}</span>
        {host && (
          <button type="button" onClick={() => setLive((v) => !v)} aria-pressed={live} title={isPull ? 'プル型は常時SSH接続でpsを60秒ごとに取得します（検知は視聴に関係なく常時稼働）' : ''} className={`ml-auto inline-flex items-center gap-1 rounded-full border px-2.5 py-1 text-xs font-semibold ${live ? 'border-transparent bg-red-600 text-white' : 'border-line text-muted hover:text-fg'}`}>
            {live ? <><span className="inline-block h-2 w-2 animate-pulse rounded-full bg-white" />ライブ監視中（停止）</> : (isPull ? '▶ ライブ監視（SSH常時・60秒）' : '▶ ライブ監視')}
          </button>
        )}
      </div>

      {live && (
        <div className="space-y-3 rounded-lg border border-red-300 bg-red-50/40 p-3 dark:border-red-900 dark:bg-red-950/20">
          <div className="flex items-center gap-2 text-sm font-semibold">ライブ監視{isPull && <span className="text-[11px] font-normal text-muted">（プル型：SSH常時・60秒ごと）</span>}<span className="ml-auto font-normal"><LiveBadge connected={liveConn} lastAt={liveAt} staleSec={isPull ? 90 : 10} label={isPull ? 'SSH常時' : 'ライブ'} /></span></div>
          {!frame ? <p className="py-4 text-center text-xs text-muted">ライブ接続中… 最初のスナップショットを待っています{isPull ? '（最大60秒）' : ''}。</p> : (() => {
            const sys = frame.sys;
            const cpuTot = frame.procs.reduce((a, p) => a + (p.cpu || 0), 0);
            const memPct = sys && sys.memTotalKb ? Math.round((sys.memUsedKb / sys.memTotalKb) * 100) : null;
            const cpuPct = sys && sys.ncpu ? Math.round((cpuTot / (sys.ncpu * 100)) * 100) : null;
            const bar = (pct: number | null) => pct == null ? 'bg-slate-300' : pct >= 90 ? 'bg-red-600' : pct >= 70 ? 'bg-amber-500' : 'bg-emerald-500';
            return (<>
              <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                <div className="rounded border border-line bg-panel p-2"><div className="text-[11px] text-muted">CPU合計</div><div className="text-lg font-bold tabular-nums">{Math.round(cpuTot)}%{sys ? <span className="text-xs font-normal text-muted"> / {sys.ncpu * 100}%</span> : ''}</div><div className="mt-1 h-1.5 overflow-hidden rounded bg-bg"><div className={`h-full ${bar(cpuPct)}`} style={{ width: `${Math.min(100, cpuPct ?? 0)}%` }} /></div></div>
                <div className="rounded border border-line bg-panel p-2"><div className="text-[11px] text-muted">メモリ</div><div className="text-lg font-bold tabular-nums">{sys ? fmtMB(Math.round(sys.memUsedKb / 1024)) : '—'}{sys ? <span className="text-xs font-normal text-muted"> / {fmtMB(Math.round(sys.memTotalKb / 1024))}</span> : ''}</div><div className="mt-1 h-1.5 overflow-hidden rounded bg-bg"><div className={`h-full ${bar(memPct)}`} style={{ width: `${Math.min(100, memPct ?? 0)}%` }} /></div></div>
                <div className="rounded border border-line bg-panel p-2"><div className="text-[11px] text-muted">スワップ使用</div><div className="text-lg font-bold tabular-nums">{sys ? fmtMB(Math.round(sys.swapUsedKb / 1024)) : '—'}</div></div>
                <div className="rounded border border-line bg-panel p-2"><div className="text-[11px] text-muted">プロセス数</div><div className="text-lg font-bold tabular-nums">{frame.procs.length}</div></div>
              </div>
              {cpuHist.length > 1 && (
                <div className="rounded border border-line bg-panel p-2">
                  <div className="mb-1 text-[11px] text-muted">CPU合計（ライブ）</div>
                  <Chart scans={cpuHist.map((x) => x.t)} mode="line" h={90} unit="%" pl={34} series={[{ color: 'var(--accent)', vals: cpuHist.map((x) => x.v) }]} maxLine={sys ? { value: sys.ncpu * 100, label: `${sys.ncpu}×100%` } : undefined} />
                </div>
              )}
              <p className="text-[11px] text-muted">下の「ps インベントリ」がライブ更新中です（数秒ごと・%CPUやRSSが動きます）。各列クリックで並び替え、「接続」はこのホストの外向き通信をPIDで突き合わせた件数。ライブ値は表示専用で保存されません。</p>
            </>);
          })()}
        </div>
      )}

      {sum && (
        <div className="flex flex-wrap items-center gap-2 text-sm">
          {live && <span className="inline-flex items-center gap-1 text-[11px] font-semibold text-red-600"><span className="inline-block h-2 w-2 animate-pulse rounded-full bg-red-600" />ライブ</span>}
          <span className="rounded border border-line bg-panel px-3 py-1">プロセス {flashN(sum.procs)}</span>
          <span className="rounded border border-line bg-panel px-3 py-1">ユーザー {flashN(sum.users)}</span>
          <span className="rounded border border-line bg-panel px-3 py-1">最大CPU {flashN(`${sum.maxCpu}%`)}</span>
          <span className="rounded border border-line bg-panel px-3 py-1">最大RSS {flashN(`${sum.maxRssMb}M`)}</span>
          {sum.memTotalMb != null && <span className="rounded border border-line bg-panel px-3 py-1">物理RAM <b>{fmtMB(sum.memTotalMb)}</b></span>}
          {sum.swapTotalMb != null && sum.swapTotalMb > 0 && <span className="rounded border border-line bg-panel px-3 py-1">スワップ <b>{fmtMB(sum.swapTotalMb)}</b></span>}
          {sum.ncpu != null && <span className="rounded border border-line bg-panel px-3 py-1">CPUコア <b>{sum.ncpu}</b></span>}
        </div>
      )}

      {d && (d.suspicious.length === 0
        ? <p className="rounded-md border border-green-600 bg-green-50 px-3 py-2 text-sm text-green-700 dark:bg-green-950/40 dark:text-green-200">🟢 要確認プロセスなし</p>
        : <div className="space-y-1">{d.suspicious.map((a, i) => (
            <div key={i} className="flex items-start gap-2 rounded-md border border-line bg-panel p-2 text-sm">
              <span className={`rounded px-1.5 py-0.5 text-[10px] font-bold ${SEVC[a.severity] ?? ''}`}>{a.severity}</span>
              <span className="min-w-0 break-all">{a.title}</span>
            </div>))}</div>)}

      <div className="rounded-lg border border-line p-3">
        <div className="mb-2 flex items-center gap-2">
          <span className="text-sm font-semibold">ps インベントリ（{live ? 'ライブ・数秒ごと更新' : '最新'}）{live && <span className="ml-1 inline-block h-2 w-2 animate-pulse rounded-full bg-red-600 align-middle" />}</span>
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="プロセス名 / ユーザー" className="input ml-auto w-48 text-xs" />
        </div>
        <div className="max-h-96 overflow-auto rounded border border-line">
          <table className="tbl font-mono text-xs"><thead><tr><Th k="usr" label="USER" /><Th k="pid" label="PID" /><Th k="cpu" label="%CPU" /><Th k="rssMb" label="RSS" /><Th k="stat" label="STAT" /><Th k="conn" label="接続" /><Th k="cmd" label="COMMAND" /></tr></thead>
            <tbody>{ps.map((p) => {
              const pc = conns[p.pid] ?? [];
              const flag = live ? liveFlag(p.cmd, p.ppid, byPid) : null;
              return (
              <tr key={p.pid} className={flag ? 'bg-red-50 dark:bg-red-950/30' : ''}>
                <td>{p.usr}</td><td>{p.pid}</td>
                <td className={p.cpu >= 90 ? 'font-bold text-red-600' : ''}>{live ? <span key={p.cpu} className="cellflash">{p.cpu}</span> : p.cpu}</td>
                <td>{live ? <span key={p.rssMb} className="cellflash">{p.rssMb}M</span> : `${p.rssMb}M`}</td>
                <td>{p.stat}</td>
                <td className="whitespace-nowrap">{live ? <span key={pc.length} className="cellflash">{pc.length ? <span title={pc.map((c) => `${c.raddr}:${c.rport}`).join('\n')} className="text-accent">🌐 {pc.length}</span> : <span className="text-muted">—</span>}</span> : (pc.length ? <span title={pc.map((c) => `${c.raddr}:${c.rport}`).join('\n')} className="text-accent">🌐 {pc.length}</span> : <span className="text-muted">—</span>)}</td>
                <td className="max-w-[320px] truncate" title={flag ? `${flag}\n${p.cmd}` : p.cmd}>{flag && <span className="mr-1 font-bold text-red-600" title={flag}>⚠</span>}{p.deleted ? '⚠(deleted) ' : ''}<MaskFree>{p.cmd}</MaskFree></td>
              </tr>);
            })}</tbody></table>
        </div>
        <p className="mt-1 text-xs text-muted">{ps.length} / {(live && frame ? frame.procs.length : d?.ps?.length) ?? 0} 表示</p>
      </div>

      {d?.scans?.length ? (
        <>
          <div className="rounded-lg border border-line p-3">
            <div className="mb-1 flex flex-wrap items-baseline gap-x-2">
              <span className="text-sm font-semibold">メモリ使用（実使用 ＋ スワップ）</span>
              {d.sys && <span className="text-[11px] text-muted">物理RAM {fmtMB(d.sys.memTotalMb)}{d.sys.swapTotalMb > 0 ? `・スワップ ${fmtMB(d.sys.swapTotalMb)}` : '・スワップなし'}</span>}
            </div>
            {d.sys ? (<>
              <Chart scans={d.scans} mode="area" h={150} unit="M" pl={40}
                series={[{ name: '実使用RAM', color: '#2557d6', vals: d.memUsed }, { name: 'スワップ使用', color: '#dc2626', vals: d.swapUsed }]}
                maxLine={{ value: d.sys.memTotalMb, label: `物理RAM ${fmtMB(d.sys.memTotalMb)}` }} />
              <div className="mt-1 flex flex-wrap gap-2 text-[11px] text-muted">
                <span className="inline-flex items-center gap-1"><span className="inline-block h-2.5 w-2.5 rounded-sm" style={{ background: '#2557d6' }} />実使用RAM</span>
                <span className="inline-flex items-center gap-1"><span className="inline-block h-2.5 w-2.5 rounded-sm" style={{ background: '#dc2626' }} />スワップ使用</span>
                <span className="inline-flex items-center gap-1"><span className="inline-block h-0.5 w-4" style={{ background: '#dc2626' }} />物理RAM上限</span>
              </div>
            </>) : (
              <p className="py-6 text-center text-xs text-muted">総メモリ・スワップ量はエージェント更新（0.1.17）後の次回収集から表示されます。下の「プロセス別RSS内訳」は現在も表示中です。</p>
            )}
          </div>
          <div className="rounded-lg border border-line p-3">
            <div className="mb-1 text-sm font-semibold">メモリ内訳（プロセス別 RSS 積み上げ）</div>
            <Chart scans={d.scans} mode="area" h={150} unit="M" pl={40} series={d.memStack.map((s, i) => ({ name: s.name, color: COLORS[i % COLORS.length], vals: s.rss }))} />
            <div className="mt-1 flex flex-wrap gap-2 text-[11px] text-muted">
              {d.memStack.map((s, i) => <span key={i} className="inline-flex items-center gap-1"><span className="inline-block h-2.5 w-2.5 rounded-sm" style={{ background: COLORS[i % COLORS.length] }} />{s.name}</span>)}
            </div>
            <p className="mt-1 text-[11px] text-muted">※ RSS合計は共有メモリを多重計上するため、上の実使用RAMより大きく出ることがあります（offender特定用）。</p>
          </div>
          <div className="rounded-lg border border-line p-3">
            <div className="mb-1 flex flex-wrap items-baseline gap-x-2">
              <span className="text-sm font-semibold">CPU（%cpu 合計）</span>
              {d.sys && <span className="text-[11px] text-muted">上限 {d.sys.ncpu}コア × 100% = {d.sys.ncpu * 100}%</span>}
            </div>
            <Chart scans={d.scans} mode="line" h={110} unit="%" pl={34} series={[{ color: 'var(--accent)', vals: d.cpuTotal }]}
              maxLine={d.sys ? { value: d.sys.ncpu * 100, label: `上限 ${d.sys.ncpu}×100%` } : undefined} />
          </div>

          <div className="rounded-lg border border-line p-3">
            <div className="mb-2 text-sm font-semibold">同一PIDの時系列</div>
            <div className="mb-2 flex flex-wrap gap-1">
              {d.pids.map((p, i) => <button key={p.pid} type="button" onClick={() => setSel(i)} className={`rounded-full border px-2.5 py-1 text-xs font-mono ${i === sel ? 'border-transparent bg-accent text-white dark:text-black' : 'border-line text-muted'}`}>{p.name} {p.pid}</button>)}
            </div>
            {pid && (
              <div className="grid gap-3 sm:grid-cols-2">
                <div><div className="mb-1 text-xs text-muted">rss_kb（MB）</div><Chart scans={d.scans} mode="line" h={110} unit="M" pl={34} series={[{ color: '#7c5cd6', vals: pid.rss }]} /></div>
                <div><div className="mb-1 text-xs text-muted">%cpu</div><Chart scans={d.scans} mode="line" h={110} unit="%" pl={34} series={[{ color: '#d33a3a', vals: pid.cpu }]} /></div>
              </div>
            )}
          </div>
        </>
      ) : null}

    </div>
  );
}
