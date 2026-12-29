'use client';

import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useMemo, useRef, useState, useTransition } from 'react';
import { Masked } from '@/components/Mask';
import { saveSystemsBulk } from '@/app/(console)/actions';
import { validSystemUrl } from '@/lib/systemmeta';

export interface BulkRow {
  id: number; host_id: string; host: string; root: string; name: string;
  exposure: string; environment: string; criticality: string; url: string;
}
type Key = 'exposure' | 'environment' | 'criticality' | 'url';
type Edit = Partial<Record<Key, string>>;

// Short labels: the column header already names the attribute.
const OPTS: Record<Exclude<Key, 'url'>, [string, string][]> = {
  exposure: [['public', '外部公開'], ['internal', '非公開'], ['unknown', '未設定']],
  environment: [['prod', 'prod'], ['stag', 'stag'], ['dev', 'dev'], ['unknown', '未設定']],
  criticality: [['high', '高'], ['normal', '中'], ['low', '低']],
};

function Seg({ label, value, opts, onPick }: { label: string; value: string; opts: [string, string][]; onPick: (v: string) => void }) {
  return (
    <div role="group" aria-label={label} className="inline-flex overflow-hidden rounded-md border border-line">
      {opts.map(([v, l]) => {
        const on = v === value;
        const tone = !on ? 'bg-panel hover:bg-bg' : v === 'public' ? 'bg-red-600 text-white' : v === 'unknown' ? 'bg-slate-500 text-white' : 'bg-accent text-white dark:text-black';
        return (
          <button key={v} type="button" aria-pressed={on} onClick={() => onPick(v)}
            className={`min-h-[36px] whitespace-nowrap border-r border-line px-2.5 text-xs last:border-r-0 ${tone}`}>{l}</button>
        );
      })}
    </div>
  );
}

// URL cell. Reading is the default: the URL is a link that opens in a new tab. The pencil (or "＋ URLを追加" when
// empty) swaps in an input; Enter or leaving the field keeps the text as a pending edit, Esc discards what
// was typed this time. Nothing is written until the page-level 保存. An invalid value stays in edit mode.
function UrlCell({ name, value, bad, onChange }: { name: string; value: string; bad: boolean; onChange: (v: string) => void }) {
  const [editing, setEditing] = useState(false);
  const before = useRef(value);
  const cancelled = useRef(false);
  const open = () => { before.current = value; cancelled.current = false; setEditing(true); };
  if (editing || bad) {
    return (
      <div>
        <input type="url" inputMode="url" autoFocus={editing} aria-label={`${name} の URL`} aria-invalid={bad} value={value} maxLength={500}
          placeholder="https://example.com" spellCheck={false} autoComplete="off"
          onChange={(e) => onChange(e.target.value)}
          onBlur={() => { if (!cancelled.current) onChange(value.trim()); setEditing(false); }}
          onKeyDown={(e) => {
            if (e.key === 'Enter') e.currentTarget.blur();
            if (e.key === 'Escape') { cancelled.current = true; onChange(before.current); setEditing(false); }
          }}
          className={`input h-9 font-mono text-xs ${bad ? 'border-red-500' : ''}`} />
        <div className={`mt-0.5 text-[11px] ${bad ? 'text-red-600' : 'text-muted'}`}>{bad ? 'http:// か https:// で始めてください' : 'Enter で確定・Esc で取消・空欄で削除'}</div>
      </div>
    );
  }
  if (!value) return <button type="button" onClick={open} className="btn-ghost min-h-[36px] px-2.5 text-xs text-muted">＋ URLを追加</button>;
  return (
    <div className="flex max-w-[340px] items-center gap-1">
      <a href={value} target="_blank" rel="noopener noreferrer" title={`${value}（別タブで開く）`}
        className="inline-flex min-h-[36px] min-w-0 items-center gap-1 text-accent hover:underline">
        <span className="truncate font-mono text-xs">{value.replace(/^https?:\/\//i, '').replace(/\/$/, '')}</span>
        <svg className="h-3.5 w-3.5 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <path d="M14 4h6v6" /><path d="M20 4l-9 9" /><path d="M18 14v5a1 1 0 01-1 1H5a1 1 0 01-1-1V7a1 1 0 011-1h5" />
        </svg>
        <span className="sr-only">（別タブで開く）</span>
      </a>
      <button type="button" onClick={open} aria-label={`${name} の URL を編集`} title="URLを編集"
        className="ml-auto inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-md text-muted hover:bg-bg hover:text-fg">
        <svg className="h-4 w-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <path d="M4 20h4L19 9l-4-4L4 16v4z" /><path d="M13.5 6.5l4 4" />
        </svg>
      </button>
    </div>
  );
}

// All projects grouped by host. Edits are held locally (changed rows are tinted) and saved together.
export function BulkSystems({ rows, heading = 'プロジェクトの一括設定' }: { rows: BulkRow[]; heading?: string }) {
  const router = useRouter();
  const [edits, setEdits] = useState<Record<number, Edit>>({});
  const [onlyUnset, setOnlyUnset] = useState(false);
  const [msg, setMsg] = useState('');
  const [pending, start] = useTransition();

  const cur = (r: BulkRow, k: Key) => edits[r.id]?.[k] ?? r[k];
  const set = (r: BulkRow, k: Key, v: string) => {
    setMsg('');
    setEdits((prev) => {
      const e: Edit = { ...prev[r.id], [k]: v };
      if (e[k] === r[k]) delete e[k];
      const next = { ...prev };
      if (Object.keys(e).length) next[r.id] = e; else delete next[r.id];
      return next;
    });
  };
  const isUnset = (r: BulkRow) => r.exposure === 'unknown' || r.environment === 'unknown';
  const changed = Object.keys(edits).length;
  const badUrl = rows.some((r) => edits[r.id]?.url !== undefined && !validSystemUrl(edits[r.id]!.url!.trim()));
  const unsetCount = useMemo(() => rows.filter(isUnset).length, [rows]);
  // Filter on the saved values, so a row does not vanish the moment it is classified.
  const shown = onlyUnset ? rows.filter(isUnset) : rows;
  const byHost = new Map<string, BulkRow[]>();
  for (const r of shown) byHost.set(r.host_id, [...(byHost.get(r.host_id) ?? []), r]);

  const save = () => start(async () => {
    const res = await saveSystemsBulk(Object.entries(edits).map(([id, e]) => ({ id: Number(id), ...e })));
    if (res.error) { setMsg(res.error); return; }
    setEdits({});
    setMsg(`${res.saved}件を保存しました`);
    router.refresh();
  });
  const chip = (on: boolean) => `min-h-[36px] rounded-full border border-line px-3.5 text-xs ${on ? 'bg-fg text-panel' : 'bg-panel hover:bg-bg'}`;

  return (
    <>
      <div className="flex flex-wrap items-center gap-3">
        <h2 className="text-lg font-semibold">{heading}</h2>
        <div className="flex gap-2">
          <button type="button" aria-pressed={!onlyUnset} onClick={() => setOnlyUnset(false)} className={chip(!onlyUnset)}>すべて {rows.length}</button>
          <button type="button" aria-pressed={onlyUnset} onClick={() => setOnlyUnset(true)} className={chip(onlyUnset)}>未設定あり {unsetCount}</button>
        </div>
        {changed === 0 && <span className="ml-auto text-sm text-muted" aria-live="polite">{msg || '変更はありません'}</span>}
      </div>
      {/* unsaved changes: a bar pinned to the viewport, so saving never needs a scroll back to the top */}
      {changed > 0 && (
        <div role="region" aria-label="未保存の変更" aria-live="polite"
          className="fixed inset-x-3 bottom-20 z-40 mx-auto flex max-w-3xl flex-wrap items-center gap-2 rounded-lg border border-line bg-panel px-4 py-2.5 text-sm shadow-lg md:bottom-4">
          <span className="font-semibold text-amber-700 dark:text-amber-300">未保存の変更 {changed}件</span>
          {(msg || badUrl) && <span className="text-red-600">{msg || 'URL は http:// か https:// で始めてください'}</span>}
          <button type="button" className="btn-ghost ml-auto" disabled={pending} onClick={() => { setEdits({}); setMsg(''); }}>元に戻す</button>
          <button type="button" className="btn" disabled={pending || badUrl} onClick={save}>{pending ? '保存中…' : '変更を保存'}</button>
        </div>
      )}
      <p className="text-sm text-muted">
        ホストごとに登録済みのプロジェクトを並べています（自動検出された候補は対象外です）。区分を選び、URL は鉛筆ボタンで編集して、最後にまとめて保存します。URL をクリックすると別タブで開きます。
        環境区分と URL は表示用で、検知やスコアには影響しません。
      </p>
      {shown.length === 0 && <p className="rounded-lg border border-line bg-panel p-4 text-sm text-muted">該当する登録済みプロジェクトはありません。</p>}
      {[...byHost.entries()].map(([hostId, list]) => (
        <section key={hostId} className="rounded-lg border border-line bg-panel p-4">
          <h2 className="mb-2 text-sm font-semibold"><Masked kind="host" k={hostId}>{list[0].host}</Masked>（{list.length}プロジェクト）</h2>
          <div className="relative overflow-x-auto">{/* relative: keeps the visually-hidden labels inside the scroller, so they cannot widen the page */}
            <table className="tbl min-w-[1080px]">
              <thead><tr><th className="w-[22%]">プロジェクト</th><th>外部公開区分</th><th>環境区分</th><th>重要度</th><th className="w-[32%]">URL</th></tr></thead>
              <tbody>
                {list.map((r) => {
                  const dirty = !!edits[r.id];
                  const url = cur(r, 'url');
                  const urlBad = !validSystemUrl(url.trim());
                  return (
                    <tr key={r.id} className={dirty ? 'bg-amber-50 dark:bg-amber-950/40' : ''}>
                      <td>
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Link href={`/systems/${r.id}`} className="font-medium text-accent"><Masked kind="system" k={String(r.id)}>{r.name}</Masked></Link>
                          {dirty && <span className="rounded bg-amber-200 px-1.5 text-[11px] text-amber-900">変更</span>}
                        </div>
                        <div className="break-all font-mono text-xs text-muted"><Masked kind="path">{r.root}</Masked></div>
                      </td>
                      <td><Seg label="外部公開区分" value={cur(r, 'exposure')} opts={OPTS.exposure} onPick={(v) => set(r, 'exposure', v)} /></td>
                      <td><Seg label="環境区分" value={cur(r, 'environment')} opts={OPTS.environment} onPick={(v) => set(r, 'environment', v)} /></td>
                      <td><Seg label="重要度" value={cur(r, 'criticality')} opts={OPTS.criticality} onPick={(v) => set(r, 'criticality', v)} /></td>
                      <td><UrlCell name={r.name} value={url} bad={urlBad} onChange={(v) => set(r, 'url', v)} /></td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      ))}
      {/* keep the last rows clear of the pinned bar */}
      {changed > 0 && <div className="h-16" aria-hidden="true" />}
    </>
  );
}
