'use client';

import { useEffect, useRef, useState } from 'react';
import { Masked, MaskFree } from '@/components/Mask';
import { CopyBlock } from '@/components/CopyBlock';
import { CAT_LABEL } from '@/lib/logcat';
import { applyLogFilter, readLogFilter, LOG_EVENT, type LogFilter, type LogField } from '@/lib/logfilter';
import { logViewPrompt } from '@/lib/logprompt';

interface Line { ts: string | null; received_at: string; source: string; message: string; host: string }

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

export function RawLogs({ hosts, ruleTitles, vhosts, retentionDays, initialHost }: { hosts: Record<string, string>; ruleTitles: Record<string, string>; vhosts: string[]; retentionDays: number; initialHost?: string }) {
  const [filter, setFilter] = useState<LogFilter>({});
  const [lines, setLines] = useState<Line[] | null>(null);
  const [meta, setMeta] = useState<{ fellBack: boolean; latest: string | null }>({ fellBack: false, latest: null });
  const [loading, setLoading] = useState(false);
  const [showPrompt, setShowPrompt] = useState(false);
  const ctx: Ctx = { hosts, ruleTitles };
  const reqId = useRef(0);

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
      .then((d) => { if (id === reqId.current) { setLines(d.lines ?? []); setMeta({ fellBack: !!d.fellBack, latest: d.latest ?? null }); } })
      .catch(() => { if (id === reqId.current) { setLines([]); setMeta({ fellBack: false, latest: null }); } })
      .finally(() => { if (id === reqId.current) setLoading(false); });
  }, [filter]);

  // 'host' is driven by the top host switcher (shown as a static label), so it is not a removable chip here.
  const conds = (Object.keys(filter) as LogField[]).filter((k) => k !== 'hours' && k !== 'host' && filter[k]);
  const hours = filter.hours ?? '24';
  const set = (patch: LogFilter) => applyLogFilter(patch, { scroll: false });
  const hostName = filter.host ? (hosts[filter.host] ?? '') : '';

  return (
    <div>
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

      <div className="mb-2 text-xs text-muted">対象ホスト：<span className="font-medium text-fg">{filter.host ? <Masked kind="host">{hostName || filter.host}</Masked> : '全ホスト'}</span>（上の「ホスト」タブで切替）</div>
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
      ) : lines.length === 0 ? (
        <p className="text-sm text-muted">この条件に該当する生ログはありません。{filter.day ? `（${filter.day} は生ログの保存期間 ${retentionDays}日 を過ぎている可能性があります）` : ''}</p>
      ) : (
        <div className={`font-mono text-xs ${loading ? 'opacity-50' : ''}`}>
          {lines.map((l, i) => (
            <div key={i} className="flex flex-wrap gap-x-3 border-b border-line py-1 sm:flex-nowrap">
              <span className="whitespace-nowrap text-muted">{l.ts ? new Date(l.ts).toLocaleString('ja-JP') : new Date(l.received_at).toLocaleString('ja-JP')}</span>
              <span className="whitespace-nowrap text-muted"><Masked kind="host">{l.host}</Masked></span>
              <button type="button" onClick={() => set({ source: l.source, cat: '', vhost: '', rule: '' })} className="max-w-[14rem] truncate whitespace-nowrap text-left text-accent">{l.source}</button>
              <span className="w-full min-w-0 break-all sm:w-auto sm:flex-1"><MaskFree>{l.message}</MaskFree></span>
            </div>
          ))}
          {lines.length >= 300 && <p className="mt-2 text-xs text-muted">最新300行を表示（さらに絞り込んでください）。</p>}
        </div>
      )}
    </div>
  );
}
