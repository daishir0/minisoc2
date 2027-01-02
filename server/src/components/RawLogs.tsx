'use client';

import { useEffect, useRef, useState } from 'react';
import { Masked, MaskFree } from '@/components/Mask';
import { CopyBlock } from '@/components/CopyBlock';
import { CAT_LABEL, matchCat } from '@/lib/logcat';
import { LiveBadge } from '@/components/LiveBadge';
import { applyLogFilter, readLogFilter, LOG_EVENT, type LogFilter, type LogField } from '@/lib/logfilter';
import { logViewPrompt } from '@/lib/logprompt';
import { textHasTrusted, trustedLabel, type TrustedIp } from '@/lib/ipallow';
import { logTone, type LogTone } from '@/lib/logtone';

// Row tint and the colour of the text that decided it (status code / matched words), per tone.
const TONE_ROW: Record<LogTone, string> = {
  err: 'bg-red-100/80 dark:bg-red-950/40',
  warn: 'bg-amber-100/80 dark:bg-amber-950/40',
  redir: 'bg-slate-100 dark:bg-slate-800/50',
  ok: 'bg-green-50 dark:bg-green-950/30',
};
const TONE_TEXT: Record<LogTone, string> = {
  err: 'font-bold text-red-700 dark:text-red-300',
  warn: 'font-bold text-amber-800 dark:text-amber-300',
  redir: 'font-bold text-slate-600 dark:text-slate-300',
  ok: 'font-bold text-green-800 dark:text-green-300',
};

interface Line { ts: string | null; received_at: string; source: string; message: string; host: string; _k?: number; _new?: boolean }

const p2 = (n: number) => String(n).padStart(2, '0');
// Compact local time for the phone layout (the year is dropped; the date filter carries it).
const shortTime = (d: Date) => `${p2(d.getMonth() + 1)}/${p2(d.getDate())} ${p2(d.getHours())}:${p2(d.getMinutes())}:${p2(d.getSeconds())}`;

// Highlight every occurrence of `term` (yellow) within a text node, for click-to-trace.
function marked(text: string, term: string) {
  if (!term || term.length < 2) return text;
  const parts = text.split(term);
  if (parts.length < 2) return text;
  return parts.map((p, i) => (i === 0 ? <span key={i}>{p}</span> : <span key={i}><mark className="rounded bg-yellow-300 text-black dark:bg-yellow-400">{term}</mark>{p}</span>));
}

const CHIP_LABEL: Record<string, (v: string, ctx: Ctx) => string> = {
  host: (v, c) => `ホスト：${c.hosts[v] ?? v}`,
  cat: (v) => `カテゴリ：${CAT_LABEL[v] ?? v}`,
  vhost: (v) => `サイト：${v}`,
  status: (v) => `ステータス：${v}`,
  source: (v) => `ソース：${v.replace(/^file:/, '')}`,
  rule: (v, c) => `ルール：${c.ruleTitles[v] ?? v}`,
  day: (v) => `日付：${v}`,
  q: (v) => `検索：${v}`,
};
interface Ctx { hosts: Record<string, string>; ruleTitles: Record<string, string> }

export function RawLogs({ hosts, ruleTitles, vhosts, retentionDays, initialHost, trustedIps = [], pullHosts = [], pullLag = {} }: { hosts: Record<string, string>; ruleTitles: Record<string, string>; vhosts: string[]; retentionDays: number; initialHost?: string; trustedIps?: TrustedIp[]; pullHosts?: string[]; pullLag?: Record<string, number | null> }) {
  const [filter, setFilter] = useState<LogFilter>({});
  const [lines, setLines] = useState<Line[] | null>(null);
  const [meta, setMeta] = useState<{ fellBack: boolean; latest: string | null }>({ fellBack: false, latest: null });
  const [loading, setLoading] = useState(false);
  const [showPrompt, setShowPrompt] = useState(false);
  const [showTrusted, setShowTrusted] = useState(false); // default: hide trusted-IP lines
  const [hl, setHl] = useState(''); // selected text → highlight across raw logs
  const [pending, setPending] = useState(''); // touch selection waiting for the "highlight" tap
  const [openMap, setOpenMap] = useState<Record<number, boolean>>({}); // rows opened / closed by hand (phone width)
  const [clamped, setClamped] = useState<Set<number>>(new Set()); // rows whose message is cut at three lines
  const [held, setHeld] = useState<Line[]>([]); // live lines held back while the reader has a row open
  const [narrow, setNarrow] = useState(false); // below the `sm` breakpoint (card layout)
  const listRef = useRef<HTMLDivElement>(null);
  const [live, setLive] = useState(false); // live-tail (SSE) for the selected host
  const [liveConn, setLiveConn] = useState(false);
  const [liveAt, setLiveAt] = useState<number | null>(null);
  const ctx: Ctx = { hosts, ruleTitles };
  const reqId = useRef(0);
  const kc = useRef(0); // monotonic keys for live-appended lines (stable React keys → flash plays once)

  useEffect(() => {
    setFilter(readLogFilter());
    const on = (e: Event) => setFilter({ ...(e as CustomEvent).detail });
    window.addEventListener(LOG_EVENT, on);
    return () => window.removeEventListener(LOG_EVENT, on);
  }, []);

  // The target host is owned by the page's 3rd-level host switcher (HostSubTabs, ?host=), not by a selector
  // here — so follow it: when the host prop changes after mount, patch filter.host (keeping the other raw-log
  // filters) and refetch. Skips first mount (readLogFilter already seeded host from the URL).
  const mounted = useRef(false);
  const prevHost = useRef<string | undefined>(initialHost);
  useEffect(() => {
    if (!mounted.current) { mounted.current = true; prevHost.current = initialHost; return; }
    if (initialHost === prevHost.current) return;
    prevHost.current = initialHost;
    setFilter((f) => { const n = { ...f }; if (initialHost) n.host = initialHost; else delete n.host; return n; });
  }, [initialHost]);

  useEffect(() => {
    const id = ++reqId.current;
    setLoading(true);
    const u = new URLSearchParams();
    for (const [k, v] of Object.entries(filter)) if (v) u.set(k, v);
    fetch('/api/logs?' + u.toString())
      .then((r) => r.ok ? r.json() : { lines: [] })
      .then((d) => { if (id === reqId.current) { setLines(((d.lines ?? []) as Line[]).map((l) => ({ ...l, _k: ++kc.current }))); setOpenMap({}); setHeld([]); setMeta({ fellBack: !!d.fellBack, latest: d.latest ?? null }); } })
      .catch(() => { if (id === reqId.current) { setLines([]); setMeta({ fellBack: false, latest: null }); } })
      .finally(() => { if (id === reqId.current) setLoading(false); });
  }, [filter]);

  // Keep the current filter in a ref so the live stream applies the SAME predicate as the backlog without
  // reopening the SSE (and churning the agent's live lease) on every filter tweak.
  const filterRef = useRef<LogFilter>(filter);
  filterRef.current = filter;
  // Pull hosts are collected by scheduled SSH (no resident agent), so they cannot live-tail; never open the
  // stream for them (no pointless SSH) and show their log lag instead.
  const isPull = !!filter.host && pullHosts.includes(filter.host);

  // Live tail: while on (and a specific host is selected), subscribe to the host's live log stream and
  // prepend new lines on top (newest-first, same as the backlog), applying the current category / site /
  // status / text / source filter client-side so the view matches what the dropdowns select. Capped at 300.
  // The browser EventSource reconnects on its own; closing it releases the server-side viewer lease.
  useEffect(() => {
    if (!live || !filter.host || isPull) return;
    const hostName = hosts[filter.host] ?? filter.host;
    setLiveConn(false); setLiveAt(null);
    const es = new EventSource(`/api/live/logs?host=${filter.host}`);
    es.onopen = () => setLiveConn(true);
    es.onmessage = (ev) => {
      setLiveConn(true); setLiveAt(Date.now());
      let payload: { entries?: { s: string; m: string; t?: string }[] };
      try { payload = JSON.parse(ev.data); } catch { return; }
      const f = filterRef.current;
      const q = (f.q ?? '').toLowerCase();
      const statusRe = f.status && /^[1-5](xx|\d\d)$/.test(f.status) ? new RegExp(`" ${f.status.endsWith('xx') ? f.status[0] + '\\d\\d' : f.status} `) : null;
      const incoming = (payload.entries ?? []).filter((e) =>
        matchCat(f.cat, e.s)
        && (!f.source || e.s === f.source)
        && (!f.vhost || e.s.toLowerCase().includes(f.vhost.toLowerCase()))
        && (!statusRe || statusRe.test(e.m))
        && (!q || e.m.toLowerCase().includes(q)));
      if (!incoming.length) return;
      const now = new Date().toISOString();
      const mapped: Line[] = incoming.map((e) => ({ ts: e.t ?? null, received_at: now, source: e.s, message: e.m, host: hostName, _k: ++kc.current, _new: true }));
      mapped.reverse();
      if (holdRef.current) setHeld((h) => [...mapped, ...h].slice(0, 300));
      else setLines((prev) => [...mapped, ...(prev ?? [])].slice(0, 300));
    };
    es.onerror = () => setLiveConn(false); // EventSource retries automatically
    return () => es.close();
  }, [live, filter.host, hosts]);

  // While a row is open on a phone (by hand, or because it holds the highlighted text), new live lines would
  // push what is being read down the screen. Hold them behind a "N new" button and release them once nothing
  // is open, or when the reader asks.
  const hold = live && (Object.values(openMap).some(Boolean) || (narrow && !!hl));
  const holdRef = useRef(false);
  useEffect(() => { holdRef.current = hold; }, [hold]);
  const flushHeld = () => { setLines((prev) => [...held, ...(prev ?? [])].slice(0, 300)); setHeld([]); };
  useEffect(() => { if (!hold && held.length) flushHeld(); });

  useEffect(() => {
    const mq = window.matchMedia('(max-width: 639px)');
    const on = () => setNarrow(mq.matches);
    on();
    mq.addEventListener('change', on);
    return () => mq.removeEventListener('change', on);
  }, []);

  // A long-press selection on a touch screen fires no mouseup, so offer the highlight through a button once
  // the selection settles. (Applying it straight away would redraw the text and drop the selection the reader
  // may still be adjusting or about to copy.)
  useEffect(() => {
    let t: ReturnType<typeof setTimeout> | undefined;
    const on = () => {
      clearTimeout(t);
      t = setTimeout(() => {
        const sel = window.getSelection();
        const s = sel?.toString().trim() ?? '';
        const inside = !!sel?.anchorNode && !!listRef.current?.contains(sel.anchorNode);
        setPending(inside && s.length >= 2 && s.length <= 80 && !s.includes('\n') && window.matchMedia('(pointer: coarse)').matches ? s : '');
      }, 250);
    };
    document.addEventListener('selectionchange', on);
    return () => { clearTimeout(t); document.removeEventListener('selectionchange', on); };
  }, []);

  // Which messages are actually cut by the three-line clamp (only those get a toggle). An open row keeps its
  // earlier answer, since it cannot be measured while open.
  useEffect(() => {
    const measure = () => {
      const root = listRef.current;
      if (!root) return;
      const seen: [number, boolean | null][] = [];
      root.querySelectorAll<HTMLElement>('[data-msg]').forEach((el) => {
        seen.push([Number(el.dataset.msg), el.dataset.open === '1' ? null : el.scrollHeight > el.clientHeight + 1]);
      });
      setClamped((cur) => {
        const next = new Set<number>();
        for (const [k, cut] of seen) if (cut ?? cur.has(k)) next.add(k);
        return next.size !== cur.size || [...next].some((k) => !cur.has(k)) ? next : cur;
      });
    };
    measure();
    window.addEventListener('resize', measure);
    return () => window.removeEventListener('resize', measure);
  });

  // Live tail needs a specific, agent (push) host; dropping to 全ホスト or a pull host turns it off.
  useEffect(() => { if ((!filter.host || isPull) && live) setLive(false); }, [filter.host, isPull, live]);

  // 'host' is driven by the top host switcher (shown as a static label), so it is not a removable chip here.
  const conds = (Object.keys(filter) as LogField[]).filter((k) => k !== 'hours' && k !== 'host' && filter[k]);
  const hours = filter.hours ?? '24';
  const set = (patch: LogFilter) => applyLogFilter(patch, { scroll: false });
  const hostName = filter.host ? (hosts[filter.host] ?? '') : '';
  const qLower = (filter.q ?? '').toLowerCase();

  return (
    <div>
      <style>{`@keyframes rawlogflash{0%{background-color:rgba(250,204,21,.55)}60%{background-color:rgba(250,204,21,.4)}100%{background-color:rgba(250,204,21,0)}}.rawlog-flash{animation:rawlogflash 1.8s ease-out}`}</style>
      {conds.length > 0 && (
        <div className="mb-3 flex flex-wrap items-center gap-2">
          <span className="text-xs text-muted">条件：</span>
          {conds.map((k) => (
            <button key={k} type="button" onClick={() => set({ [k]: '' })} className="inline-flex items-center gap-1 rounded-full border border-line px-2 py-0.5 text-xs" style={{ background: 'var(--soft)' }}>
              {(CHIP_LABEL[k] ?? ((v: string) => `${k}：${v}`))(filter[k]!, ctx)}<span className="text-muted">✕</span>
            </button>
          ))}
          <button type="button" onClick={() => applyLogFilter(Object.fromEntries(conds.map((k) => [k, ''])) as LogFilter, { scroll: false })} className="ml-auto text-xs text-accent">すべて解除</button>
        </div>
      )}

      <div className="mb-2 flex flex-wrap items-center gap-2 text-xs text-muted">
        <span>対象ホスト：<span className="font-medium text-fg">{filter.host ? <Masked kind="host">{hostName || filter.host}</Masked> : '全ホスト'}</span>（上の「ホスト」タブで切替）</span>
        {!filter.host ? <span className="ml-auto">ホストを選ぶとライブ追尾できます</span>
          : isPull ? (() => {
              const lag = pullLag[filter.host!];
              const lagText = lag == null ? '' : lag < 3600 ? `約${Math.round(lag / 60)}分` : lag < 86400 ? `約${Math.round(lag / 3600)}時間` : `約${Math.round(lag / 86400)}日`;
              return <span className="ml-auto text-muted" title="プル型ホストは常駐エージェントを持たず、SSHで定期取得します">🔌 プル型（SSH定期取得）：ライブ追尾は非対応{lagText ? `｜ログ遅延 ${lagText}` : ''}</span>;
            })()
          : (
            <span className="ml-auto flex items-center gap-2">
              {live && <LiveBadge connected={liveConn} lastAt={liveAt} />}
              <button type="button" onClick={() => setLive((v) => !v)} aria-pressed={live} className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-1 font-semibold ${live ? 'border-transparent bg-red-600 text-white' : 'border-line text-muted hover:text-fg'}`}>
                {live ? <><span className="inline-block h-2 w-2 animate-pulse rounded-full bg-white" />ライブ追尾中（停止）</> : '▶ ライブ追尾'}
              </button>
            </span>
          )}
      </div>
      {live && <div className="mb-2 text-xs text-green-600">新しいログがこの上にリアルタイムで流れてきます（上のフィルタ条件に一致する行のみ）。</div>}
      <form className="mb-3 grid grid-cols-2 gap-2 text-sm sm:flex sm:flex-wrap" onSubmit={(e) => e.preventDefault()}>
        <select value={filter.cat ?? ''} onChange={(e) => set({ cat: e.target.value })} className="input sm:w-auto">
          <option value="">カテゴリ：すべて</option>{Object.keys(CAT_LABEL).map((k) => <option key={k} value={k}>{CAT_LABEL[k]}</option>)}
        </select>
        {vhosts.length > 0 && (
          <select value={filter.vhost ?? ''} onChange={(e) => set({ vhost: e.target.value })} className="input sm:w-auto">
            <option value="">サイト：すべて</option>{vhosts.map((v) => <option key={v} value={v}>{v}</option>)}
          </select>
        )}
        <input defaultValue={filter.status ?? ''} key={'st' + (filter.status ?? '')} onKeyDown={(e) => { if (e.key === 'Enter') set({ status: (e.target as HTMLInputElement).value.trim() }); }} onBlur={(e) => set({ status: e.target.value.trim() })} placeholder="ステータス(例 4xx,403)" className="input sm:w-36" />
        {!filter.day && (
          <select value={hours} onChange={(e) => set({ hours: e.target.value })} className="input sm:w-auto">
            {['1', '6', '24', '72', '168', '720'].map((h) => <option key={h} value={h}>{Number(h) < 24 ? `${h}時間` : `${Number(h) / 24}日`}以内</option>)}
          </select>
        )}
        <input defaultValue={filter.q ?? ''} key={'q' + (filter.q ?? '')} onKeyDown={(e) => { if (e.key === 'Enter') set({ q: (e.target as HTMLInputElement).value.trim() }); }} onBlur={(e) => set({ q: e.target.value.trim() })} placeholder="本文を検索（Enter）" className="input sm:w-48" />
      </form>

      {/* Hand the slice you are now looking at to Claude Code as a READ-ONLY investigation prompt. Available
          once the view is narrowed to a host (so the prompt can host-guard); mirrors the per-screen prompts. */}
      {filter.host && (hostName) && (
        <div className="mb-3">
          <button type="button" onClick={() => setShowPrompt((v) => !v)} className="btn text-xs">
            {showPrompt ? '閉じる' : '🔎 この表示内容をClaudeで調査（READ-ONLYプロンプト）'}
          </button>
          {showPrompt && (
            <div className="mt-2">
              <CopyBlock
                text={logViewPrompt({
                  host: hostName, hostId: filter.host!,
                  source: filter.source, cat: filter.cat, vhost: filter.vhost,
                  day: filter.day, status: filter.status, q: filter.q,
                  sample: (lines ?? []).map((l) => `${l.source} ${l.message}`),
                })}
                mask={[{ from: hostName, kind: 'host' }]}
              />
            </div>
          )}
        </div>
      )}

      {meta.fellBack && lines && lines.length > 0 && (
        <div className="mb-3 rounded-md border border-amber-400 bg-amber-50 px-3 py-2 text-xs text-amber-900 dark:bg-amber-950 dark:text-amber-100">
          直近{Number(hours) < 24 ? `${hours}時間` : `${Number(hours) / 24}日`}に新しいログはありませんでした。<b>最後に取り込んだ分</b>を新しい順に表示しています{meta.latest ? `（最終取り込み ${new Date(meta.latest).toLocaleString('ja-JP')}）` : ''}。期間を広げる／「日付」で絞ると狙った範囲を表示できます。
        </div>
      )}
      {lines === null ? (
        <p className="text-sm text-muted">読み込み中…</p>
      ) : (() => {
        const trustedCount = trustedIps.length ? (lines ?? []).filter((l) => textHasTrusted(l.message, trustedIps)).length : 0;
        const shown = showTrusted ? lines : lines.filter((l) => !(trustedIps.length && textHasTrusted(l.message, trustedIps)));
        return (<>
          {trustedIps.length > 0 && (
            <div className="mb-2 flex flex-wrap items-center gap-2 text-xs">
              <label className="flex items-center gap-1.5 text-muted"><input type="checkbox" checked={showTrusted} onChange={(e) => setShowTrusted(e.target.checked)} /> 信頼済みIPも表示</label>
              {trustedCount > 0 && <span className="text-muted">{showTrusted ? `うち信頼済み ${trustedCount}行（左端に水色の線）` : `信頼済みIPの ${trustedCount}行を非表示中`}</span>}
            </div>
          )}
          {hl && (
            <div className="mb-2 flex flex-wrap items-center gap-2 text-xs text-muted">
              <span>選択中：<span className="rounded bg-yellow-300 px-1 text-black">{hl.length > 24 ? hl.slice(0, 24) + '…' : hl}</span> を強調</span>
              <button type="button" onClick={() => setHl('')} className="text-accent">解除</button>
            </div>
          )}
          {shown.length === 0 ? (
            <p className="text-sm text-muted">この条件に該当する生ログはありません。{filter.day ? `（${filter.day} は生ログの保存期間 ${retentionDays}日 を過ぎている可能性があります）` : ''}{trustedCount > 0 && !showTrusted ? '（信頼済みIPは非表示中）' : ''}</p>
          ) : (
            <div ref={listRef} onMouseUp={() => { const s = window.getSelection()?.toString().trim() ?? ''; if (s.length >= 2 && s.length <= 80) setHl(s); }} className={`font-mono text-xs sm:overflow-x-auto ${loading ? 'opacity-50' : ''}`}>
              {held.length > 0 && (
                <button type="button" onClick={flushHeld} className="mb-2 w-full rounded-md border border-accent py-1.5 font-sans text-xs font-semibold text-accent">新着 {held.length} 件を表示</button>
              )}
              <div className="sm:min-w-[640px]">
                <div className="hidden grid-cols-[13rem_9rem_12rem_1fr] gap-x-3 border-b-2 border-line px-2 pb-1 text-[11px] font-semibold text-muted sm:grid">
                  <span>時刻</span><span>ホスト</span><span>ソース</span><span>メッセージ</span>
                </div>
                {shown.map((l, i) => {
                  const trust = trustedIps.length ? trustedLabel(l.message, trustedIps) : null;
                  const k = l._k ?? -1 - i;
                  // Below `sm` a long message is cut at three lines. A row that holds the highlighted or searched
                  // text opens by itself so the match is never hidden; a tap on the toggle overrides that.
                  const auto = (!!hl && l.message.includes(hl)) || (!!qLower && l.message.toLowerCase().includes(qLower));
                  const isOpen = openMap[k] ?? auto;
                  const d = new Date(l.ts ?? l.received_at);
                  const tone = logTone(l.message);
                  const seg = (t: string) => (hl ? marked(t, hl) : <MaskFree>{t}</MaskFree>);
                  const cut = l.source.lastIndexOf('/') + 1; // directory part muted, file name stressed
                  return (
                    <div key={`l${k}`} className={`flex flex-wrap items-baseline gap-x-2 border-b border-line py-1.5 sm:grid sm:grid-cols-[13rem_9rem_12rem_1fr] sm:items-stretch sm:gap-x-3 sm:py-1 px-2 ${tone ? TONE_ROW[tone.tone] : ''} ${trust ? 'shadow-[inset_3px_0_0_#38a3d1]' : ''} ${l._new ? 'rawlog-flash' : ''}`}>
                      <span className="whitespace-nowrap text-[11px] text-muted sm:text-xs"><span className="sm:hidden">{shortTime(d)}</span><span className="hidden sm:inline">{d.toLocaleString('ja-JP')}</span></span>
                      <span className={`truncate text-[11px] text-muted sm:block sm:max-w-none sm:text-xs ${filter.host ? 'hidden' : 'max-w-[7rem]'}`}><Masked kind="host">{l.host}</Masked></span>
                      {trust && <span className="rounded bg-sky-200 px-1 text-[10px] text-sky-900 sm:hidden dark:bg-sky-900 dark:text-sky-100">信頼: {trust}</span>}
                      <button type="button" onClick={() => set({ source: l.source, cat: '', vhost: '', rule: '' })} className="min-w-0 basis-full break-all text-left text-[11px] text-accent sm:basis-auto sm:self-start sm:text-xs" title={l.source}><span className="text-muted">{l.source.slice(0, cut)}</span><span className="font-semibold">{l.source.slice(cut)}</span></button>
                      <span data-msg={k} data-open={isOpen ? '1' : '0'} className={`min-w-0 basis-full break-all ${isOpen ? '' : 'line-clamp-3 sm:line-clamp-none'}`}>{trust && <span className="mr-1 hidden rounded bg-sky-200 px-1 text-[10px] text-sky-900 sm:inline dark:bg-sky-900 dark:text-sky-100" title="信頼済みIPを含む行">信頼: {trust}</span>}{tone ? <>{seg(l.message.slice(0, tone.at))}<span className={TONE_TEXT[tone.tone]}>{l.message.slice(tone.at, tone.at + tone.len)}</span>{seg(l.message.slice(tone.at + tone.len))}</> : seg(l.message)}</span>
                      {clamped.has(k) && (
                        <div className="basis-full sm:hidden">
                          <button type="button" aria-expanded={isOpen} onClick={() => setOpenMap((m) => ({ ...m, [k]: !isOpen }))} className="py-1.5 pr-4 font-sans text-xs text-accent">{isOpen ? '閉じる ▴' : '全文 ▾'}</button>
                        </div>
                      )}
                    </div>
                  );
                })}
                {lines.length >= 300 && <p className="mt-2 text-xs text-muted">最新300行を表示（さらに絞り込んでください）。</p>}
              </div>
              {pending && pending !== hl && (
                <button type="button" onPointerDown={(e) => e.preventDefault()} onClick={() => { setHl(pending); setPending(''); window.getSelection()?.removeAllRanges(); }}
                  className="fixed bottom-4 left-1/2 z-40 max-w-[90vw] -translate-x-1/2 truncate rounded-full bg-yellow-300 px-4 py-2 font-sans text-xs font-semibold text-black shadow-lg">「{pending.length > 24 ? pending.slice(0, 24) + '…' : pending}」を強調</button>
              )}
            </div>
          )}
        </>);
      })()}
    </div>
  );
}
